#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read a test loader's real ExitBootServices keys, statuses and halt PC through QMP."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import qemu_asm_smoke as harness
else:
    import qemu_asm_smoke as harness

TRACE_BYTES = 528
INVALID_PARAMETER = 0x8000000000000002
PREFIX = b"K18 ARM EBS trace"
ANNOUNCEMENT = re.compile(PREFIX + rb"(?: 0x([0-9a-f]{16}))" * 3)


def announcement(serial):
    lines = [line.rstrip(b"\r") for line in serial.split(b"\n")[:-1]]
    announcements = [i for i, line in enumerate(lines) if line.startswith(PREFIX)]
    if not announcements:
        return None
    index = announcements[0]
    if any(line in harness.MARKERS[3:] for line in lines[:index]):
        raise RuntimeError("kernel output before trace announcement")
    match = ANNOUNCEMENT.fullmatch(lines[index])
    if len(announcements) != 1 or not match:
        raise RuntimeError("malformed or duplicate trace announcement")
    trace, start, end = (int(address, 16) for address in match.groups())
    if not (0x40000000 <= trace <= 0x50000000 - TRACE_BYTES and trace % 8 == 0
            and 0x40000000 <= start < end <= 0x50000000 and start % 4 == 0 and end - start == 8
            and (trace + TRACE_BYTES <= start or end <= trace)):
        raise RuntimeError("announced trace or halt bounds outside aligned virt RAM")
    return trace, start, end


def decode_trace(data):
    if len(data) != TRACE_BYTES or data[:8] != b"K18EBST1":
        raise RuntimeError("invalid trace size or magic")
    count, = struct.unpack_from("<Q", data, 8)
    if count > 16:
        raise RuntimeError("trace event count exceeds capacity")
    events = list(struct.iter_unpack("<4Q", data[16:16 + 32 * count]))
    for kind, _, passed, status in events:
        if kind not in (1, 2) or (kind == 1 and (passed or status)):
            raise RuntimeError("malformed trace event")
    return events


def completed(mode, events, serial, pc, bounds):
    lines = serial.splitlines()
    recovery = mode == "recover-once"
    if not recovery and any(marker in lines for marker in harness.MARKERS[3:]):
        raise RuntimeError("kernel output in exhaustion mode")
    attempts = 2 if recovery else 5
    # First two map events are the preliminary FDT map and the saved map A.
    for index, (kind, latest, passed, status) in enumerate(events):
        if index < 2 or index % 2 == 0:
            if kind != 1 or (index >= 2 and latest == events[1][1]):
                raise RuntimeError("missing fresh map or stale key did not change")
        else:
            success = recovery and index == 5
            expected_key = latest if success else events[1][1]
            if (kind != 2 or latest != events[index - 1][1] or passed != expected_key
                    or status != (0 if success else INVALID_PARAMETER)):
                raise RuntimeError("incorrect exit key, status, or event ordering")
    if len(events) > 2 + 2 * attempts:
        raise RuntimeError("excess exit attempts")
    if len(events) < 2 + 2 * attempts:
        if any(marker in lines for marker in harness.MARKERS[3:]):
            raise RuntimeError("kernel output before a successful ExitBootServices record")
        return False
    if recovery:
        return harness.MARKERS[3] in [line.rstrip(b"\r") for line in serial.split(b"\n")[:-1]]
    return pc is not None and pc % 4 == 0 and bounds[0] <= pc < bounds[1]


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise RuntimeError("QEMU observation timed out")
    return seconds


class Monitor:
    def __init__(self, connection, deadline):
        self.connection = connection
        self.deadline = deadline
        self.buffer = bytearray()
        self.sequence = 0
        if "QMP" not in self.receive():
            raise RuntimeError("missing QMP greeting")
        self.command("qmp_capabilities")

    def receive(self):
        while b"\n" not in self.buffer:
            self.connection.settimeout(remaining(self.deadline))
            try:
                chunk = self.connection.recv(4096)
            except TimeoutError as error:
                raise RuntimeError("QMP timed out") from error
            if not chunk or len(self.buffer) + len(chunk) > 65536:
                raise RuntimeError("closed or oversized QMP response")
            self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b"\n")
        reply = json.loads(line)
        if not isinstance(reply, dict):
            raise RuntimeError("malformed QMP response")
        return reply

    def command(self, name, **arguments):
        self.sequence += 1
        request = {"execute": name, "id": self.sequence, "arguments": arguments}
        self.connection.settimeout(remaining(self.deadline))
        self.connection.sendall(json.dumps(request).encode() + b"\r\n")
        while True:
            remaining(self.deadline)
            reply = self.receive()
            if "event" in reply:
                continue
            if reply.get("id") != self.sequence or "return" not in reply:
                raise RuntimeError(f"QMP {name} failed: {reply!r}")
            return reply["return"]

    def snapshot(self, trace, directory):
        self.command("stop")
        if self.command("query-status").get("status") != "paused":
            raise RuntimeError("QEMU failed to pause")
        dump = directory / "trace.bin"
        dump.unlink(missing_ok=True)
        # Run QEMU in the private directory, so HMP never parses a host path.
        result = self.command("human-monitor-command", **{
            "command-line": f"pmemsave 0x{trace:x} {TRACE_BYTES} trace.bin"})
        if result or dump.stat().st_size != TRACE_BYTES:
            raise RuntimeError(f"invalid pmemsave result: {result!r}")
        events = decode_trace(dump.read_bytes())
        registers = self.command("human-monitor-command", **{
            "command-line": "info registers", "cpu-index": 0})
        match = re.search(r"\bPC=\s*([0-9a-fA-F]+)\b", registers)
        if not match:
            raise RuntimeError("CPU 0 PC missing from monitor")
        return events, int(match[1], 16)


def observe(process, directory, mode, startup_timeout, output_timeout):
    serial = bytearray()
    deadline = time.monotonic() + startup_timeout
    monitor = None
    confirm_halt = False

    def read_serial(delay):
        nonlocal deadline
        ready, _, _ = select.select([process.stdout], [], [], delay)
        while ready:
            chunk = os.read(process.stdout.fileno(), min(4096, harness.OUTPUT_LIMIT + 1 - len(serial)))
            if not chunk:
                raise RuntimeError("QEMU exited or closed serial output")
            if not serial:
                deadline = time.monotonic() + output_timeout
            serial.extend(chunk)
            if len(serial) > harness.OUTPUT_LIMIT:
                raise RuntimeError("QEMU serial output limit exceeded")
            ready, _, _ = select.select([process.stdout], [], [], 0)
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited ({process.returncode})")
        return harness.TERMINAL_ESCAPE.sub(b"", serial)

    with ExitStack() as resources:
        while True:
            output = read_serial(min(0.05, remaining(deadline)))
            addresses = announcement(output)
            if not addresses:
                continue
            if monitor is None:
                connection = resources.enter_context(socket.socket(socket.AF_UNIX))
                connection.settimeout(remaining(deadline))
                connection.connect(str(directory / "qmp.sock"))
                monitor = Monitor(connection, deadline)
            events, pc = monitor.snapshot(addresses[0], directory)
            # Stop and the monitor reads may race serial already in the pipe.
            # Drain it while the guest is paused before accepting its evidence.
            output = read_serial(0)
            announcement(output)
            done = completed(mode, events, output, pc, addresses[1:])
            if done and (mode == "recover-once" or confirm_halt):
                if output.split(b"\n")[-1].startswith(PREFIX):
                    raise RuntimeError("incomplete duplicate trace announcement")
                return output, events, pc
            confirm_halt = done
            monitor.command("cont")


@contextmanager
def qemu_session(args, kernel, *, qmp=False):
    """Stage the two-file volume and private variables and reap the guest on exit."""
    with tempfile.TemporaryDirectory(prefix="k18-qmp-") as name:
        directory = Path(name).resolve()
        disk = directory / "disk"
        boot_dir = disk / "EFI" / "BOOT"
        boot_dir.mkdir(parents=True)
        shutil.copyfile(args.efi, boot_dir / "BOOTAA64.EFI")
        shutil.copyfile(kernel, disk / "KERNEL.ELF")
        shutil.copyfile(args.firmware_vars, directory / "vars.fd")
        code = str(args.firmware_code.resolve()).replace(",", ",,")
        executable = shutil.which(args.qemu)
        if executable is None:
            raise FileNotFoundError(f"QEMU executable not found: {args.qemu}")
        command = [str(Path(executable).resolve()), "-machine", "virt", "-cpu", "cortex-a72",
                   "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
                   "-monitor", "none",
                   "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                   "-drive", "if=pflash,format=raw,unit=1,file=vars.fd",
                   "-drive", "if=none,format=raw,id=boot,readonly=on,file=fat:disk",
                   "-device", "virtio-blk-device,drive=boot"]
        if qmp:
            command.extend(("-qmp", "unix:qmp.sock,server=on,wait=off"))
        with subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            try:
                yield process, directory
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def boot(args):
    with qemu_session(args, args.kernel, qmp=True) as (process, directory):
        return observe(process, directory, args.mode, args.startup_timeout, args.output_timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("recover-once", "exhaustion"), required=True)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--startup-timeout", type=harness.positive_seconds, default=30)
    parser.add_argument("--output-timeout", type=harness.positive_seconds, default=30)
    args = parser.parse_args()
    try:
        output, events, pc = boot(args)
    except (RuntimeError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)
    sys.stdout.flush()
    for kind, latest, passed, status in events:
        print(f"kind={kind} map={latest:#x} passed={passed:#x} status={status:#018x}")
    print(f"CPU 0 PC={pc:#x}")


if __name__ == "__main__":
    main()
