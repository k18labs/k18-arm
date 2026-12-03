import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import qemu_stale_map_smoke as stale


ANNOUNCE = b"K18 ARM EBS trace 0x0000000040102000 0x0000000040110000 0x0000000040110008"
KERNEL = b"K18 ARM kernel entry v1\r\n"
INVALID = 0x8000000000000002


def trace(events):
    records = b"".join(struct.pack("<4Q", *event) for event in events)
    return b"K18EBST1" + struct.pack("<Q", len(events)) + records.ljust(512, b"\0")


PRE = [(1, 12, 0, 0), (1, 16, 0, 0)]
INVALID_PAIR = [(1, 24, 0, 0), (2, 24, 16, INVALID)]
SUCCESS_PAIR = [(1, 25, 0, 0), (2, 25, 25, 0)]


class StaleEvidenceTests(unittest.TestCase):
    def check(self, events, mode="recover-once", serial=KERNEL, pc=0x40110000):
        return stale.completed(mode, stale.decode_trace(trace(events)), serial,
                               pc, (0x40110000, 0x40110008))

    def test_recovery_requires_saved_key_fresh_retry_real_status_and_kernel(self):
        events = PRE + INVALID_PAIR + SUCCESS_PAIR
        self.assertTrue(self.check(events))
        self.assertFalse(self.check(events, serial=b""))
        for earlier in ([], PRE, PRE + INVALID_PAIR, events[:-1]):
            for marker in (KERNEL, b"K18 ARM diagnostic UART ready"):
                with self.subTest(earlier=earlier, marker=marker), self.assertRaises(RuntimeError):
                    self.check(earlier, serial=marker)
        for index, replacement in (
            (2, (1, 16, 0, 0)), (3, (2, 24, 23, INVALID)), (3, (2, 25, 16, INVALID)),
            (3, (2, 24, 16, 2)), (5, (2, 25, 16, 0)), (5, (2, 25, 25, INVALID)),
        ):
            with self.subTest(replacement=replacement), self.assertRaises(RuntimeError):
                self.check(events[:index] + [replacement] + events[index + 1:])
        with self.assertRaises(RuntimeError):
            self.check(events + SUCCESS_PAIR)

    def test_exhaustion_needs_five_invalid_returns_and_halt_pc(self):
        events = PRE + INVALID_PAIR * 5
        self.assertTrue(self.check(events, "exhaustion", b"", 0x40110004))
        self.assertFalse(self.check(events[:-2], "exhaustion", b""))
        for pc in (None, 0x4010fffc, 0x40110001, 0x40110008):
            self.assertFalse(self.check(events, "exhaustion", b"", pc))
        for invalid in (PRE + INVALID_PAIR * 6, events[:-1] + [(2, 24, 16, 0)]):
            with self.assertRaises(RuntimeError):
                self.check(invalid, "exhaustion", b"")
        for marker in (KERNEL, b"K18 ARM diagnostic UART ready"):
            with self.assertRaises(RuntimeError):
                self.check(events, "exhaustion", marker)

    def test_malformed_trace_and_physical_ranges(self):
        for blob in (b"", trace(PRE)[:-1], b"badmagic" + trace(PRE)[8:],
                     trace(PRE)[:8] + struct.pack("<Q", 17) + bytes(512),
                     trace([(3, 0, 0, 0)]), trace([(1, 1, 9, 0)])):
            with self.assertRaises(RuntimeError):
                stale.decode_trace(blob)
        self.assertEqual(stale.announcement(ANNOUNCE + b"\r\n"),
                         (0x40102000, 0x40110000, 0x40110008))
        for line in (KERNEL + ANNOUNCE, ANNOUNCE + b"\n" + ANNOUNCE,
                     ANNOUNCE.replace(b"40102000", b"4fffff00"),
                     ANNOUNCE.replace(b"40102000", b"40102001"),
                     ANNOUNCE.replace(b"40110008", b"40110000"),
                     ANNOUNCE.replace(b"40110008", b"4ff00000"), ANNOUNCE[:-1]):
            with self.assertRaises(RuntimeError):
                stale.announcement(line + b"\n")

    def test_monitor_must_receive_greeting_and_command_response_within_deadline(self):
        import time
        left, right = socket.socketpair()
        with left, right:
            right.sendall(b'{"QMP":{}}\r\n')
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                stale.Monitor(left, time.monotonic() + 0.05)

    def test_exit_and_silence_cannot_pass(self):
        with tempfile.TemporaryDirectory() as name:
            for code, message in (("pass", "exited"), ("import time; time.sleep(3)", "timed out")):
                with subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE) as proc:
                    try:
                        with self.assertRaisesRegex(RuntimeError, message):
                            stale.observe(proc, Path(name), "exhaustion", 0.15, 0.15)
                    finally:
                        proc.kill()

    def test_forbidden_serial_queued_during_final_paused_snapshot(self):
        # Real serial pipe and QMP socket. The external emulator stand-in sends
        # a late marker before returning CPU registers for the resampled halt.
        self.run_monitor_guest("exhaustion", PRE + INVALID_PAIR * 5, PRE + INVALID_PAIR * 5, 2)

    def test_recovery_cannot_credit_early_marker_on_a_later_successful_snapshot(self):
        self.run_monitor_guest("recover-once", PRE + INVALID_PAIR, PRE + INVALID_PAIR + SUCCESS_PAIR, 1)

    def run_monitor_guest(self, mode, first_events, later_events, marker_sample):
        guest = """
import json, os, socket, sys, time
from pathlib import Path
with socket.socket(socket.AF_UNIX) as server:
    server.bind("qmp.sock")
    server.listen()
    print(sys.argv[1], flush=True)
    connection, _ = server.accept()
    with connection, connection.makefile("rwb", buffering=0) as stream:
        stream.write(b'{"QMP":{}}\\r\\n')
        samples = 0
        for line in stream:
            request = json.loads(line)
            cmd, args = request["execute"], request["arguments"]
            result = {}
            if cmd == "query-status":
                result = {"status": "paused"}
            elif cmd == "human-monitor-command":
                if args["command-line"] == "pmemsave 0x40102000 528 trace.bin":
                    Path("trace.bin").write_bytes(Path("later" if samples else "first").read_bytes())
                    result = ""
                else:
                    assert args == {"command-line": "info registers", "cpu-index": 0}
                    samples += 1
                    if samples == int(sys.argv[2]):
                        os.write(1, b"K18 ARM kernel entry v1\\n")
                    result = "PC=0000000040110004"
            else:
                assert cmd in ("qmp_capabilities", "stop", "cont")
            stream.write(json.dumps({"return": result, "id": request["id"]}).encode() + b"\\n")
"""
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "first").write_bytes(trace(first_events))
            (directory / "later").write_bytes(trace(later_events))
            with subprocess.Popen([sys.executable, "-c", guest, ANNOUNCE.decode(), str(marker_sample)],
                                  cwd=directory, stdout=subprocess.PIPE) as process:
                try:
                    with self.assertRaisesRegex(RuntimeError, "kernel output"):
                        stale.observe(process, directory, mode, 2, 2)
                finally:
                    process.kill()
