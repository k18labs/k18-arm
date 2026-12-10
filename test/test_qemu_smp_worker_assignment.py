# SPDX-License-Identifier: Apache-2.0
"""Host checks for SMP assignment QEMU relocation diagnostics."""

from __future__ import annotations

import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from qemu_smp_worker_assignment_smoke import relocation_from_pc


class AssignmentRelocationTests(unittest.TestCase):
    def test_fault_before_test_done_uses_fault_park_pc(self):
        # Before test_done, the boot CPU may fault in a nested call and X29 can
        # point at that call's frame. The fault park PC remains a stable anchor.
        result_symbol = 0xA400
        fault_symbol = 0x8120
        relocation = 0x4EBE0000
        for offset in (0, 4):
            with self.subTest(offset=offset):
                self.assertEqual(
                    relocation_from_pc(relocation + fault_symbol + offset,
                                       result_symbol, fault_symbol),
                    (relocation, offset),
                )

    def test_success_after_test_done_uses_test_park_pc(self):
        result_symbol = 0xA400
        relocation = 0x4EBE0000
        fault_symbol = 0x8120
        for offset in (0, 4):
            with self.subTest(offset=offset):
                self.assertEqual(
                    relocation_from_pc(relocation + result_symbol + offset,
                                       result_symbol, fault_symbol),
                    (relocation, offset),
                )

    def test_rejects_unrecognized_runtime_pc(self):
        with self.assertRaisesRegex(RuntimeError, "known park loop"):
            relocation_from_pc(0x4EBE80A0, 0xA400, 0x8120)


if __name__ == "__main__":
    unittest.main()
