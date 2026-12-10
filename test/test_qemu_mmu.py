# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import json
import struct
import sys
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qemu_mmu_smoke as smoke


def fault_record(*, vector=4, ec=0x25, dfsc=0x0F, write=True,
                 elr=0x40101234, far=0x40200000, spsr=0x3C5):
    esr = (ec << 26) | dfsc | ((1 if write else 0) << 6)
    return struct.pack("<6Q", smoke.FAULT_MAGIC, vector, esr, elr, far, spsr)


class MmuEnableTests(unittest.TestCase):
    def test_live_register_inspection_selects_boot_cpu_from_smp_dump(self):
        class FakeQmp:
            def __init__(self):
                self.call = None

            def command(self, name, **arguments):
                self.call = (name, arguments)
                return (
                    "CPU#0\nPC=0000000040101000 X19=0000000041000000 "
                    "X29=0000000042000000 SP=0000000043000000 "
                    "X30=0000000040100100 PSTATE=00000000600003c5\n"
                    "CPU#1\nPC=0000000040102000 X19=0000000000000000 "
                    "X29=0000000045000000 SP=0000000046000000 "
                    "X30=0000000040100200 PSTATE=00000000600003c5\n"
                )

        qmp = FakeQmp()
        registers, _ = smoke._registers(qmp)

        self.assertEqual(qmp.call, ("human-monitor-command", {
            "command-line": "info registers", "cpu-index": 0,
        }))
        self.assertEqual(registers["X19"], 0x41000000)
        self.assertEqual(registers["PC"], 0x40101000)

    def test_live_profile_requires_exact_stock_or_validated_dtb_shape(self):
        self.assertEqual(smoke.validate_live_fdt_expectation(3, 0, 0, 3),
                         "FDT_MISSING (strict rejection)")
        self.assertEqual(smoke.validate_live_fdt_expectation(
            0, 0x4ECF9000, 0x1DFD, 0), "validated live DTB")

    def test_live_profile_rejects_status_pointer_and_size_mismatches(self):
        rejected = (
            (0, 0, 0, 3),
            (3, 0x40000000, 0x1000, 3),
            (0, 0, 0x1000, 0),
            (0, 0x40000001, 0x1000, 0),
            (0, 0x40000000, 39, 0),
            (0, 0x40000000, 256 * 1024 + 1, 0),
            (0, (1 << 64) - 4096, 4097, 0),
            (0, (1 << 64) - 4096, 4096, 0),
        )
        for fields in rejected:
            with self.subTest(fields=fields), self.assertRaises(RuntimeError):
                smoke.validate_live_fdt_expectation(*fields)
        with self.assertRaisesRegex(ValueError, "expected live status"):
            smoke.validate_live_fdt_expectation(3, 0, 0, 1)
        with self.assertRaisesRegex(RuntimeError, "status"):
            smoke.validate_live_fdt_expectation(None, 0, 0, 3)

    def test_mmu_variant_build_overrides_ambient_profile_status(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": ""})()
        with patch.dict(smoke.os.environ, {"LIVE_PROFILE_STATUS": "3"}), \
             patch.object(smoke.subprocess, "run", return_value=completed) as run:
            smoke.build_test_variant(1, 2, 0)
        self.assertEqual(run.call_args.kwargs["env"]["LIVE_PROFILE_STATUS"], "0")

    def test_task6_manifest_keeps_fault_triggers_in_test_only_kernel(self):
        manifest = json.loads((ROOT / "tools/phase2-build/mmu-test.json").read_text())
        sources = manifest["efi_sources"] + manifest["kernel_sources"]
        self.assertTrue(sources)
        self.assertTrue(all(path.endswith(".S") for path in sources))
        self.assertIn("src/arm64/mmu_enable.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/kernel_entry.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/exception_vectors.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/kernel_mmu_test.S", manifest["kernel_sources"])
        product = (ROOT / "tools/build_phase1.sh").read_text()
        self.assertNotIn("kernel_mmu_test", product)
        self.assertNotIn("K18_MMU_TEST_CASE", product)

    def test_transition_has_checked_tail_handoff_and_exact_enable_order(self):
        source = (ROOT / "src/arm64/mmu_enable.S").read_text()
        self.assertEqual(smoke.audit_transition_source(source), [])
        broken = source.replace("VMALLE1", "VMALLE2")
        self.assertTrue(smoke.audit_transition_source(broken))

    def test_no_old_stack_access_after_stack_switch(self):
        source = (ROOT / "src/arm64/mmu_enable.S").read_text()
        self.assertEqual(smoke.audit_no_old_stack_after_switch(source), [])
        broken = source.replace("b       k18_mmu_enabled_continue",
                                "str     x0, [sp, #-8]!\n    b       k18_mmu_enabled_continue")
        self.assertTrue(smoke.audit_no_old_stack_after_switch(broken))

    def test_alias_helper_preserves_saved_link_register(self):
        source = (ROOT / "src/arm64/mmu_enable.S").read_text()
        self.assertEqual(smoke.audit_alias_helper_frame(source), [])
        broken = source.replace("str     x26, [sp, #104]",
                                "str     x26, [sp, #8]")
        self.assertTrue(smoke.audit_alias_helper_frame(broken))

    def test_stage_result_field_uses_32_bit_aligned_store(self):
        source = (ROOT / "src/arm64/kernel_mmu_test.S").read_text()
        self.assertIn("str     wzr, [x20, #MMU_RUN_STAGE_OFFSET]", source)
        self.assertNotIn("str     xzr, [x20, #MMU_RUN_STAGE_OFFSET]", source)

    def test_el2_source_profile_reports_firmware_el1_return_trap(self):
        self.assertTrue(smoke.is_el1_efi_return_trap({
            "PC": 0x4EA48158, "X30": 0x4EA48150, "PSTATE": 0x800003C5,
        }, (0x4EA46000, 0x4EA49000)))
        self.assertFalse(smoke.is_el1_efi_return_trap({
            "PC": 0x4E9B2A0C, "X30": 0x4E9B2A90, "PSTATE": 0x600003C5,
        }, (0x4EA46000, 0x4EA49000)))
        self.assertFalse(smoke.is_el1_efi_return_trap({
            "PC": 0x4EA48158, "X30": 0x4EA48150, "PSTATE": 0x800003C9,
        }, (0x4EA46000, 0x4EA49000)))
        # A real terminal fault can also stop 12 bytes after LR. It is kernel
        # text, outside the loaded EFI image, so it must not be called EFI trap.
        self.assertFalse(smoke.is_el1_efi_return_trap({
            "PC": 0x4E9B2A9C, "X30": 0x4E9B2A90, "PSTATE": 0x600003C5,
        }, (0x4EA46000, 0x4EA49000)))

    def test_full_post_enable_map_comparison_rejects_mutations(self):
        expected = [
            {"va": 0x40001000, "pa": 0x40001000, "memory_type": "normal",
             "permission": "ro", "executable": True},
            {"va": 0x40002000, "pa": 0x40002000, "memory_type": "normal",
             "permission": "rw", "executable": False},
        ]
        self.assertEqual(smoke.compare_full_mapping_sets(expected, expected), expected)
        mutations = (
            [expected[0]],  # missing leaf
            [*expected, {"va": 0x40003000, "pa": 0x40003000,
                         "memory_type": "normal", "permission": "rw",
                         "executable": False}],  # unexpected leaf
            [expected[0], {**expected[1], "pa": 0x40004000}],  # wrong PA
            [expected[0], {**expected[1], "permission": "ro"}],  # wrong attributes
        )
        for actual in mutations:
            with self.subTest(actual=actual):
                with self.assertRaisesRegex(ValueError, "mapping sets differ"):
                    smoke.compare_full_mapping_sets(expected, actual)

    def test_qmp_test_result_uses_fixed_versioned_320_byte_schema(self):
        record = bytearray(320)
        struct.pack_into("<Q4I", record, 0, smoke.TEST_RESULT_MAGIC, 1, 1, 0, 0)
        struct.pack_into("<20Q", record, 24, *range(20))
        struct.pack_into("<4I", record, 184, 44, 5, 132, 65537)
        struct.pack_into("<9Q", record, 200, *range(9))
        parsed = smoke.decode_test_result(bytes(record))
        self.assertEqual(parsed["status"], 1)
        self.assertEqual(parsed["root_pa"], 0)
        self.assertEqual(parsed["pa_bits"], 44)
        self.assertEqual(parsed["active_sp"], 5)
        with self.assertRaisesRegex(ValueError, "size"):
            smoke.decode_test_result(bytes(319))

    def test_qmp_alias_audit_checks_rw_xn_leaves_and_four_guard_holes(self):
        result = {
            "kernel_stack_base": 0x41000000, "kernel_stack_bytes": 65536,
            "kernel_alias_base": 0x7FF0001000, "kernel_alias_top": 0x7FF0011000,
            "exception_stack_base": 0x42000000, "exception_stack_bytes": 4096,
            "exception_alias_base": 0x7FF1001000, "exception_alias_top": 0x7FF1002000,
        }
        mappings = []
        for alias, physical, size in (
            (result["kernel_alias_base"], result["kernel_stack_base"], 65536),
            (result["exception_alias_base"], result["exception_stack_base"], 4096),
        ):
            mappings.extend({
                "va": alias + offset, "pa": physical + offset,
                "memory_type": "normal", "permission": "rw", "executable": False,
            } for offset in range(0, size, 4096))
        self.assertEqual(smoke.audit_stack_alias_mappings(mappings, result),
                         {"alias_leaves": 17, "guard_pages": 4})
        mappings[0]["executable"] = True
        with self.assertRaisesRegex(ValueError, "alias leaf differs"):
            smoke.audit_stack_alias_mappings(mappings, result)

    def test_readonly_fixtures_do_not_share_pages_with_mutable_records(self):
        symbols = {
            "k18_mmu_test_boot_info": 0x69000,
            "k18_mmu_test_result": 0x69778,
            "k18_mmu_test_map": 0xD000,
            "k18_fault_record": 0xD088,
        }
        with self.assertRaisesRegex(ValueError, "share a page"):
            smoke.audit_test_fixture_page_isolation(symbols)
        symbols["k18_mmu_test_boot_info"] = 0x6A000
        symbols["k18_mmu_test_map"] = 0xE000
        self.assertEqual(smoke.audit_test_fixture_page_isolation(symbols),
                         {"readonly_fixture_pages": 2, "mutable_record_pages": 2})

    def test_mmu_test_uart_uses_validated_synthetic_platform_record(self):
        source = (ROOT / "src/arm64/kernel_entry.S").read_text()
        self.assertIn("#if defined(K18_PHASE2) || defined(K18_MMU_TEST)", source)

    def test_alias_l2_children_are_valid_table_descriptors(self):
        source = (ROOT / "src/arm64/mmu_enable.S").read_text()
        self.assertIn("orr     x12, x24, #3", source)
        self.assertIn("str     x12, [x11]", source)
        self.assertIn("orr     x12, x25, #3", source)

    def test_guarded_alias_layout_maps_both_stacks_with_guard_pages(self):
        layout = smoke.stack_alias_layout(0x7FF0000000, 0x7FF1000000,
                                          0x41000000, 65536,
                                          0x42000000, 4096)
        self.assertEqual(layout["kernel_alias"], (0x7FF0001000, 0x7FF0011000))
        self.assertEqual(layout["exception_alias"], (0x7FF1001000, 0x7FF1002000))
        self.assertEqual(layout["kernel_alias_top"], 0x7FF0011000)
        self.assertEqual(layout["exception_alias_top"], 0x7FF1002000)
        self.assertEqual(layout["guards"], [
            (0x7FF0000000, 0x7FF0000000 + 4096),
            (0x7FF0011000, 0x7FF0011000 + 4096),
            (0x7FF1000000, 0x7FF1000000 + 4096),
            (0x7FF1002000, 0x7FF1002000 + 4096),
        ])

    def test_fault_record_decodes_current_el_permission_fault(self):
        record = smoke.decode_fault_record(fault_record())
        self.assertEqual(record["magic"], smoke.FAULT_MAGIC)
        self.assertEqual(record["vector"], 4)
        self.assertEqual(record["esr_ec"], 0x25)
        self.assertEqual(record["dfsc"], 0x0F)
        self.assertTrue(record["write"])
        self.assertEqual(record["far"], 0x40200000)
        self.assertEqual(record["spsr"] & 0x3C0, 0x3C0)
        self.assertEqual(record["spsr"] & 0xF, 5)

    def test_fault_case_requires_expected_abort_vector_direction_and_addresses(self):
        case = {"name": "write_ro", "vector": 4, "ec": 0x25, "dfsc": 0x0F,
                "write": True, "elr": 0x40101234, "far": 0x40200000}
        self.assertEqual(smoke.validate_fault_case(fault_record(), case)["name"], "write_ro")
        with self.assertRaisesRegex(ValueError, "write direction"):
            smoke.validate_fault_case(fault_record(write=False), case)
        with self.assertRaisesRegex(ValueError, "fault address"):
            smoke.validate_fault_case(fault_record(far=0x40201000), case)
        with self.assertRaisesRegex(ValueError, "faulting instruction"):
            smoke.validate_fault_case(fault_record(elr=0x40101238), case)

    def test_nx_fault_uses_instruction_abort_syndrome(self):
        case = {"name": "execute_rw", "vector": 4, "ec": 0x21, "dfsc": 0x0F,
                "write": False, "elr": 0x40105678, "far": 0x40300000}
        record = fault_record(vector=4, ec=0x21, dfsc=0x0F, write=False,
                             elr=0x40105678, far=0x40300000)
        self.assertEqual(smoke.validate_fault_case(record, case)["name"], "execute_rw")

    def test_nx_probe_records_attempted_fetch_as_elr_and_far(self):
        source = (ROOT / "src/arm64/kernel_mmu_test.S").read_text()
        block = source.split("#elif K18_MMU_TEST_CASE == 3", 1)[1].split("#elif K18_MMU_TEST_CASE >= 4", 1)[0]
        self.assertEqual(block.count("adr     x9, k18_mmu_test_nx_probe"), 2)
        self.assertNotIn(".Ltrigger_execute_data", block)

    def test_fault_record_rejects_unwritten_or_recursive_record(self):
        with self.assertRaisesRegex(ValueError, "terminal fault record"):
            smoke.decode_fault_record(bytes(48))
        with self.assertRaisesRegex(ValueError, "record size"):
            smoke.decode_fault_record(bytes(47))

    def test_fault_matrix_contains_both_permission_and_four_guard_probes(self):
        names = [case["name"] for case in smoke.fault_cases()]
        self.assertEqual(names, ["write_text", "write_rodata", "execute_data",
                                 "kernel_guard_low", "kernel_guard_high",
                                 "exception_guard_low", "exception_guard_high"])

    def test_fault_smoke_rejects_timeout_or_missing_terminal_record(self):
        with self.assertRaisesRegex(RuntimeError, "expected terminal fault record"):
            smoke.require_terminal_record(b"K18 ARM kernel entry\r\n", bytes(48),
                                          smoke.fault_cases()[0])
        with self.assertRaisesRegex(RuntimeError, "timed out before expected fault"):
            smoke.require_terminal_record(b"K18 ARM kernel entry\r\n", None,
                                          smoke.fault_cases()[0], timed_out=True)


if __name__ == "__main__":
    unittest.main()
