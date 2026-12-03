import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tools import qemu_fault_smoke as fault

MARKERS = (
    b"K18 ARM kernel entry v1",
    b"K18 ARM vectors installed",
    b"K18 ARM terminal fault",
)
RECORD = (
    b"record=544c55414638314b",
    b"vector=0000000000000004",
    b"esr=00000000f2000018",
    b"elr=0000000000001000",
    b"far=0000000000000000",
    b"spsr=00000000600003c5",
)

FAKE_QEMU = r'''#!/usr/bin/env python3
import os, sys, time
data = os.environ["FAULT_OUTPUT"].encode()
if os.environ.get("FAULT_SPLIT"):
    cut = int(os.environ["FAULT_SPLIT"])
    sys.stdout.buffer.write(data[:cut])
    sys.stdout.buffer.flush()
    time.sleep(0.02)
    sys.stdout.buffer.write(data[cut:])
    sys.stdout.buffer.flush()
else:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
if os.environ.get("FAULT_EXIT"):
    raise SystemExit(0)
time.sleep(20)
'''


class FaultRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.qemu = self.root / "fake-qemu"
        self.qemu.write_text(FAKE_QEMU)
        self.qemu.chmod(0o755)
        self.efi = self.root / "BOOTAA64.EFI"
        self.kernel = self.root / "KERNEL.ELF"
        self.code = self.root / "code.fd"
        self.vars = self.root / "vars.fd"
        for path in (self.efi, self.kernel, self.code, self.vars):
            path.write_bytes(b"fixture")

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, output, *, exit_early=False):
        with patch.dict(os.environ, {"FAULT_OUTPUT": output,
                                     "FAULT_EXIT": "1" if exit_early else ""}):
            return fault.boot(self.efi, self.kernel, str(self.qemu), self.code, self.vars,
                              1.0, 0.15, 0.15)

    def invoke_fragmented(self, output, split):
        with patch.dict(os.environ, {"FAULT_OUTPUT": "", "FAULT_SPLIT_OUTPUT": "",
                                     "FAULT_SPLIT": str(split)}):
            # The fake emits the configured text in two writes, with no pause-dependent pass.
            env_output = output.decode()
            with patch.dict(os.environ, {"FAULT_OUTPUT": env_output}):
                return fault.boot(self.efi, self.kernel, str(self.qemu), self.code, self.vars,
                                  1.0, 0.5, 0.15)

    def test_fault_smoke_requires_record_fields_and_halt(self):
        output = b"\r\n".join((*MARKERS, *RECORD)) + b"\r\n"
        captured = self.invoke(output.decode())
        self.assertIn(RECORD[-1], captured)

    def test_fault_smoke_accepts_fragmented_final_record_line(self):
        output = b"\r\n".join((*MARKERS, *RECORD)) + b"\r\n"
        split = output.index(b"spsr=") + len(b"spsr=") + 7
        captured = self.invoke_fragmented(output, split)
        self.assertIn(RECORD[-1], captured)

    def test_fault_smoke_does_not_accept_normal_success(self):
        output = b"\r\n".join((MARKERS[0], b"K18 ARM diagnostic UART ready")) + b"\r\n"
        with self.assertRaisesRegex(RuntimeError, "terminal fault|marker|timed out"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_missing_reordered_duplicate_or_bad_record(self):
        good = list(RECORD)
        cases = (good[:-1], [good[1], good[0], *good[2:]], [*good, good[0]],
                 [*good[:-1], b"spsr=xyz"])
        for fields in cases:
            with self.subTest(fields=fields), self.assertRaises(RuntimeError):
                self.invoke(b"\n".join((*MARKERS, *fields)).decode() + "\n")

    def test_fault_smoke_rejects_early_exit(self):
        output = b"\n".join((*MARKERS, *RECORD)).decode() + "\n"
        with self.assertRaisesRegex(RuntimeError, "exited|closed"):
            self.invoke(output, exit_early=True)

    def test_fault_smoke_rejects_later_boot_success(self):
        output = b"\n".join((*MARKERS, *RECORD, b"K18 ARM diagnostic UART ready"))
        with self.assertRaisesRegex(RuntimeError, "forbidden|success|continued|malformed"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_any_serial_after_record(self):
        output = b"\n".join((*MARKERS, *RECORD, b"unexpected serial bytes"))
        with self.assertRaisesRegex(RuntimeError, "continued after"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_output_overflow(self):
        output = (b"x" * 70000) + b"\n" + b"\n".join((*MARKERS, *RECORD)) + b"\n"
        with self.assertRaisesRegex(RuntimeError, "output limit"):
            self.invoke(output.decode())


if __name__ == "__main__":
    unittest.main()
