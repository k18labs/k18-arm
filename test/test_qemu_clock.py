# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Task 7 counter ABI, arithmetic, handoff and build isolation tests."""

from pathlib import Path
import json
import struct
import sys
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qemu_clock_smoke as smoke


class ClockArithmeticTests(unittest.TestCase):
    def test_frequency_bounds_are_inclusive(self):
        self.assertTrue(smoke.valid_frequency(1_000_000))
        self.assertTrue(smoke.valid_frequency(10_000_000_000))
        for value in (0, 999_999, 10_000_000_001, -1):
            with self.subTest(value=value):
                self.assertFalse(smoke.valid_frequency(value))

    def test_elapsed_ticks_uses_unsigned_modulo_subtraction(self):
        self.assertEqual(smoke.elapsed_ticks(0xFFFFFFFFFFFFFFF0, 0x10), 32)
        self.assertEqual(smoke.elapsed_ticks(100, 125), 25)

    def test_elapsed_rejects_regression_and_half_range(self):
        for start, end in ((100, 99), (0, 1 << 63)):
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    smoke.elapsed_ticks(start, end)

    def test_deadline_handles_no_progress_threshold_wrap_and_outer_bound(self):
        self.assertEqual(smoke.evaluate_deadline(50, [50, 50], 2, 4), "stalled")
        self.assertEqual(smoke.evaluate_deadline(50, [51], 2, 4), "pending")
        self.assertEqual(smoke.evaluate_deadline(50, [52], 2, 4), "elapsed")
        self.assertEqual(smoke.evaluate_deadline(0xFFFFFFFFFFFFFFFE, [1], 3, 4), "elapsed")
        self.assertEqual(smoke.evaluate_deadline(0, [1, 2, 3], 10, 3), "outer_timeout")


class ClockRecordTests(unittest.TestCase):
    def test_vhe_profile_requires_reported_cpu_capability(self):
        smoke.validate_clock_profile({"vhe_supported": 1}, "vhe")
        with self.assertRaisesRegex(ValueError, "ID_AA64MMFR1_EL1.VH"):
            smoke.validate_clock_profile({"vhe_supported": 0}, "vhe")
        smoke.validate_clock_profile({"vhe_supported": 0}, "el2")

    def test_partial_record_exposes_vhe_capability_for_trap_cases(self):
        record = bytearray(smoke.CLOCK_RESULT_BYTES)
        struct.pack_into("<8Q", record, 0, smoke.CLOCK_RESULT_MAGIC, 1, 0, 2,
                         1_000_000_000, 10, 12, 2)
        struct.pack_into("<4Q", record, 64, 1, 1, 0x3C0, 2)
        struct.pack_into("<Q", record, 112, 0)
        struct.pack_into("<2Q", record, 128, 1 << 31, 0x100)
        partial = smoke._clock_record_partial(bytes(record))
        self.assertEqual(partial["hcr_el2"], 1 << 31)
        self.assertEqual(partial["vhe_supported"], 1)
        smoke.validate_clock_profile(partial, "vhe")

    def test_fixed_clock_record_decodes_exact_profile_and_samples(self):
        record = bytearray(smoke.CLOCK_RESULT_BYTES)
        struct.pack_into(
            "<8Q", record, 0,
            smoke.CLOCK_RESULT_MAGIC, 1, 1, 2, 62_500_000,
            0xFFFFFFFFFFFFFFF0, 0x10, 32,
        )
        struct.pack_into("<4Q", record, 64, 0x7001, 1, 0x3C0, 8)
        struct.pack_into("<4Q", record, 96, 62_500_000, 64, 62, 1)
        struct.pack_into("<2Q", record, 128, 1 << 31, 0x100)
        parsed = smoke.decode_clock_result(bytes(record))
        self.assertEqual(parsed["source_el"], 2)
        self.assertEqual(parsed["target_el"], 1)
        self.assertEqual(parsed["frequency"], 62_500_000)
        self.assertEqual(parsed["elapsed_ticks"], 32)
        self.assertEqual(parsed["cnthctl"], 0x7001)
        self.assertEqual(parsed["hcr_el2"], 1 << 31)
        self.assertEqual(parsed["id_aa64mmfr1_el1"], 0x100)
        self.assertEqual(parsed["vhe_supported"], 1)
        self.assertEqual(parsed["daif"], 0x3C0)
        self.assertEqual(parsed["deadline_result"], 1)
        self.assertEqual(parsed["event_stream_elapsed"], 0)
        self.assertEqual(parsed["event_stream_limit"], 0)
        with self.assertRaisesRegex(ValueError, "size"):
            smoke.decode_clock_result(bytes(smoke.CLOCK_RESULT_BYTES - 1))

    def test_clock_result_validates_optional_event_stream_wake_bound(self):
        record = bytearray(smoke.CLOCK_RESULT_BYTES)
        struct.pack_into("<8Q", record, 0, smoke.CLOCK_RESULT_MAGIC, 1, 1, 2,
                         62_500_000, 10, 12, 2)
        struct.pack_into("<4Q", record, 64, 1, 1, 0x3C0, 2)
        struct.pack_into("<4Q", record, 96, 62_500_000, 5, 2, 1)
        struct.pack_into("<2Q", record, 128, 1 << 31, 0x100)
        struct.pack_into("<2Q", record, 144, 65_536, 131_072)
        parsed = smoke.decode_clock_result(bytes(record))
        self.assertEqual(parsed["event_stream_elapsed"], 65_536)
        self.assertEqual(parsed["event_stream_limit"], 131_072)
        for event_values in ((0, 131_072), (131_073, 131_072), (1, 65_536)):
            damaged = bytearray(record)
            struct.pack_into("<2Q", damaged, 144, *event_values)
            with self.subTest(event_values=event_values):
                with self.assertRaisesRegex(ValueError, "event-stream"):
                    smoke.decode_clock_result(bytes(damaged))

    def test_clock_record_rejects_invalid_magic_version_and_sample_count(self):
        record = bytearray(smoke.CLOCK_RESULT_BYTES)
        struct.pack_into("<8Q", record, 0, smoke.CLOCK_RESULT_MAGIC, 1, 1, 1,
                         62_500_000, 10, 12, 2)
        struct.pack_into("<4Q", record, 64, 0, 1, 0x3C0, 2)
        struct.pack_into("<4Q", record, 96, 62_500_000, 5, 2, 1)
        struct.pack_into("<2Q", record, 128, 0, 0)
        for offset, value, message in (
            (0, 0, "magic"), (8, 9, "version"), (88, 99, "sample count"),
        ):
            damaged = bytearray(record)
            struct.pack_into("<Q", damaged, offset, value)
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, message):
                    smoke.decode_clock_result(bytes(damaged))

    def test_clock_record_requires_normalized_hcr_at_el2(self):
        record = bytearray(smoke.CLOCK_RESULT_BYTES)
        struct.pack_into("<8Q", record, 0, smoke.CLOCK_RESULT_MAGIC, 1, 1, 2,
                         62_500_000, 10, 12, 2)
        struct.pack_into("<4Q", record, 64, 1, 1, 0x3C0, 2)
        struct.pack_into("<4Q", record, 96, 62_500_000, 5, 2, 1)
        struct.pack_into("<2Q", record, 128, (1 << 31) | (1 << 34), 0x100)
        with self.assertRaisesRegex(ValueError, "HCR_EL2"):
            smoke.decode_clock_result(bytes(record))


class ClockSourceAndBuildTests(unittest.TestCase):
    def test_clock_variant_manifest_forwards_live_profile_expectation(self):
        manifest = smoke.clock_test_manifest("trap-counter", "vhe", 0)
        self.assertIn("K18_MMU_EXPECT_LIVE_STATUS=0", manifest["defines"])
        self.assertNotIn("K18_MMU_EXPECT_LIVE_STATUS=3", manifest["defines"])
        self.assertIn("K18_TEST_EL2=1", manifest["defines"])
        with self.assertRaisesRegex(ValueError, "expected live status"):
            smoke.clock_test_manifest("normal", "el1", 1)

    def test_clock_variant_builder_accepts_expected_live_status_argument(self):
        import inspect
        self.assertIn("expected_live_status",
                      inspect.signature(smoke.build_test_variant).parameters)

    def test_clock_variant_build_overrides_ambient_profile_status(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": ""})()
        with patch.dict(smoke.os.environ, {"LIVE_PROFILE_STATUS": "3"}), \
             patch.object(smoke.subprocess, "run", return_value=completed) as run:
            smoke.build_test_variant("trap-counter", "el2", 0)
        self.assertEqual(run.call_args.kwargs["env"]["LIVE_PROFILE_STATUS"], "0")

    def test_handoff_sets_only_el1pcten_before_eret(self):
        source = (ROOT / "src/arm64/uefi_handoff.S").read_text()
        self.assertEqual(smoke.audit_el2_counter_permission(source), [])
        broken = source.replace("msr     CNTHCTL_EL2, x12", "// removed")
        self.assertTrue(smoke.audit_el2_counter_permission(broken))

    def test_clock_assembly_only_reads_counter_frequency_and_value(self):
        source = (ROOT / "src/arm64/clock.S").read_text()
        self.assertEqual(smoke.audit_clock_register_accesses(source), [])
        self.assertNotRegex(source, r"(?m)\b(?:msr|mrs)\s+(?:CNTP_TVAL_EL0|CNTP_CTL_EL0)")
        self.assertIn("movk    x9, #0x40be, lsl #16", source)
        self.assertNotIn("movk    x9, #0xbe40, lsl #16", source)

    def test_task7_manifest_is_assembly_only_and_test_objects_are_isolated(self):
        manifest = json.loads((ROOT / "tools/phase2-build/clock-test.json").read_text())
        sources = manifest["efi_sources"] + manifest["kernel_sources"]
        self.assertTrue(sources)
        self.assertTrue(all(path.endswith(".S") for path in sources))
        self.assertIn("src/arm64/clock.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/clock_test_kernel.S", manifest["kernel_sources"])
        self.assertIn("K18_CLOCK_TEST=1", manifest["defines"])
        product = (ROOT / "tools/build_phase1.sh").read_text()
        self.assertNotIn("clock_test_kernel", product)
        self.assertNotIn("K18_CLOCK_TEST", product)

    def test_product_clock_path_does_not_program_timer_or_unmask_daif(self):
        source = (ROOT / "src/arm64/clock.S").read_text()
        entry = (ROOT / "src/arm64/kernel_entry.S").read_text()
        self.assertEqual(smoke.audit_clock_register_accesses(source), [])
        self.assertEqual(smoke.audit_clock_startup_source(entry), [])

    def test_pre_mmu_sampling_preserves_task6_entry_contract(self):
        source = (ROOT / "src/arm64/kernel_entry.S").read_text()
        self.assertEqual(smoke.audit_pre_enable_clock_snapshot(source), [])
        broken = source.replace("mov     x14, xzr", "mov     x14, x0", 1)
        self.assertTrue(smoke.audit_pre_enable_clock_snapshot(broken))

    def test_inaccessible_counter_has_test_only_el2_record_vector(self):
        handoff = (ROOT / "src/arm64/uefi_handoff.S").read_text()
        clock = (ROOT / "src/arm64/clock.S").read_text()
        self.assertEqual(smoke.audit_el2_trap_test_path(handoff, clock), [])
        broken = handoff.replace("msr     VBAR_EL2, x13", "// missing test VBAR")
        self.assertTrue(smoke.audit_el2_trap_test_path(broken, clock))


if __name__ == "__main__":
    unittest.main()
