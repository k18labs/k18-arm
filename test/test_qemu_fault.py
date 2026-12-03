import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from tools import qemu_fault_smoke as fault
from tools.check_kernel_elf import ELF_HEADER, PROGRAM_HEADER

MARKERS = (
    b"K18 ARM kernel entry v1",
    b"K18 ARM vectors installed",
    b"K18 ARM terminal fault",
)
RECORD = (
    b"record=544c55414638314b",
    b"vector=0000000000000004",
    b"esr=00000000f2000018",
    b"elr=0000000040001000",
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


def fault_elf_fixture():
    """Minimal valid AArch64 PIE with one executable BRK #0x18 instruction."""
    data = bytearray(0x1004)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    ELF_HEADER.pack_into(data, 0, ident, 3, 183, 1, 0x4000, 64, 0, 0,
                         64, 56, 1, 0, 0, 0)
    PROGRAM_HEADER.pack_into(data, 64, 1, 5, 0x1000, 0x4000, 0x4000,
                             4, 4, 0x1000)
    struct.pack_into("<I", data, 0x1000, 0xD4200300)
    return data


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
        for path in (self.efi, self.code, self.vars):
            path.write_bytes(b"fixture")
        self.kernel.write_bytes(fault_elf_fixture())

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
        splits = (output.index(b"spsr=") + len(b"spsr=") + 7,
                  output.rfind(b"\r\n") + 1)
        for split in splits:
            with self.subTest(split=split):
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

    def test_fault_smoke_rejects_bad_elr_and_far(self):
        cases = (
            (3, b"elr=0000000040001002"),  # Not A64 aligned.
            (3, b"elr=0000000040001004"),  # Does not yield a page-aligned load base.
            (3, b"elr=0000000050001000"),  # Outside QEMU RAM.
            (4, b"far=0000000000000001"),  # Pinned QEMU BRK leaves FAR at zero.
        )
        for index, replacement in cases:
            fields = list(RECORD)
            fields[index] = replacement
            with self.subTest(field=replacement), self.assertRaises(RuntimeError):
                self.invoke(b"\r\n".join((*MARKERS, *fields)).decode() + "\r\n")

    def test_fault_smoke_rejects_extra_blank_line_after_record(self):
        output = b"\r\n".join((*MARKERS, *RECORD)) + b"\r\n\r\n"
        with self.assertRaisesRegex(RuntimeError, "malformed|trailing"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_early_exit(self):
        output = b"\n".join((*MARKERS, *RECORD)).decode() + "\n"
        with self.assertRaisesRegex(RuntimeError, "exited|closed"):
            self.invoke(output, exit_early=True)

    def test_fault_smoke_rejects_later_boot_success(self):
        output = b"\r\n".join((*MARKERS, *RECORD, b"K18 ARM diagnostic UART ready"))
        with self.assertRaisesRegex(RuntimeError, "forbidden|success|continued|malformed"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_any_serial_after_record(self):
        output = b"\r\n".join((*MARKERS, *RECORD, b"unexpected serial bytes"))
        with self.assertRaisesRegex(RuntimeError, "trailing serial output"):
            self.invoke(output.decode())

    def test_fault_smoke_rejects_output_overflow(self):
        output = (b"x" * 70000) + b"\n" + b"\n".join((*MARKERS, *RECORD)) + b"\n"
        with self.assertRaisesRegex(RuntimeError, "output limit"):
            self.invoke(output.decode())


if __name__ == "__main__":
    unittest.main()
