# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qemu_mmu_table_audit as audit


class TranslationTableHostTests(unittest.TestCase):
    def test_guest_result_retains_expected_live_profile_status(self):
        blob = bytearray(audit.RESULT_BYTES)
        struct.pack_into("<Q4I", blob, 0, audit.RESULT_MAGIC, 1, 1, 12, 0)
        struct.pack_into("<Q", blob, 168, 0x4ECF9000)
        struct.pack_into("<Q", blob, 176, 0x1DFD)
        self.assertEqual(audit.decode_result(bytes(blob))["live_status"], 0)
        struct.pack_into("<Q", blob, 168, 0)
        struct.pack_into("<Q", blob, 176, 0)
        struct.pack_into("<I", blob, 20, 3)
        self.assertEqual(audit.decode_result(bytes(blob))["live_status"], 3)

    def test_versioned_mmu_output_lists_only_checked_virtio_authorizations(self):
        blob = bytearray(640)
        struct.pack_into("<QII", blob, 0, 0x31554D38314B, 2, 0)
        struct.pack_into("<II", blob, 88, 1, 1)
        struct.pack_into("<QQ", blob, 112, 0x0B000000, 0x200)
        self.assertEqual(audit.decode_authorized_mmio(bytes(blob)),
                         [(0x0B000000, 0x200)])
        mmio_map = audit.synthetic_map()
        self.assertEqual(struct.unpack_from("<I", mmio_map, 80)[0], 11)
        self.assertEqual(struct.unpack_from("<Q", mmio_map, 88)[0], 0x0B000000)

    def test_versioned_mmu_output_rejects_overlapping_authorizations(self):
        blob = bytearray(640)
        struct.pack_into("<QII", blob, 0, 0x31554D38314B, 2, 0)
        struct.pack_into("<II", blob, 88, 2, 1)
        struct.pack_into("<QQQQ", blob, 112,
                         0x0B000000, 0x200, 0x0B000100, 0x200)
        with self.assertRaisesRegex(ValueError, "overlap"):
            audit.decode_authorized_mmio(bytes(blob))

    def test_versioned_mmu_output_allows_disjoint_windows_sharing_a_device_page(self):
        blob = bytearray(640)
        struct.pack_into("<QII", blob, 0, 0x31554D38314B, 2, 0)
        struct.pack_into("<II", blob, 88, 2, 1)
        struct.pack_into("<QQQQ", blob, 112,
                         0x0A000000, 0x200, 0x0A000200, 0x200)
        self.assertEqual(audit.decode_authorized_mmio(bytes(blob)),
                         [(0x0A000000, 0x200), (0x0A000200, 0x200)])

    def test_versioned_mmu_output_rejects_over_capacity_and_wrapping_ranges(self):
        blob = bytearray(640)
        struct.pack_into("<QII", blob, 0, 0x31554D38314B, 2, 0)
        struct.pack_into("<II", blob, 88, 33, 1)
        with self.assertRaisesRegex(ValueError, "capacity"):
            audit.decode_authorized_mmio(bytes(blob))
        struct.pack_into("<II", blob, 88, 1, 1)
        struct.pack_into("<QQ", blob, 112, 0xFFFFFFFFFFFFFFF0, 0x200)
        with self.assertRaisesRegex(ValueError, "invalid mapping range"):
            audit.decode_authorized_mmio(bytes(blob))

    def test_manifest_contains_only_test_assembly_and_mmu_builder(self):
        manifest = json.loads((ROOT / "tools/phase2-build/mmu-tables-test.json").read_text())
        sources = manifest["efi_sources"] + manifest["kernel_sources"]
        self.assertTrue(sources)
        self.assertTrue(all(path.endswith(".S") for path in sources))
        self.assertIn("src/arm64/mmu_tables.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/mmu_table_test_kernel.S", manifest["kernel_sources"])

    def test_mmu_builder_is_test_only_and_never_enables_translation(self):
        source = (ROOT / "src/arm64/mmu_table_test_kernel.S").read_text()
        builder = (ROOT / "src/arm64/mmu_tables.S").read_text()
        self.assertIn("k18_mmu_build", source)
        self.assertNotIn("msr     SCTLR_EL1", source.upper())
        self.assertNotIn("msr     SCTLR_EL1", builder.upper())

    def test_table_decoder_rejects_misaligned_or_missing_roots(self):
        with self.assertRaisesRegex(ValueError, "root.*aligned"):
            audit.decode_page_tables({}, 0x1001)
        with self.assertRaisesRegex(ValueError, "unreadable table page"):
            audit.decode_page_tables({}, 0x1000)

    def test_table_decoder_rejects_output_address_bits_above_selected_width(self):
        pages = audit.one_page_fixture(leaf_descriptor=audit.make_page_descriptor(
            0x2000, memory_type="normal", permission="ro", executable=False)
            | (1 << 40))
        with self.assertRaisesRegex(ValueError, "output address exceeds selected"):
            audit.decode_page_tables(pages, 0x1000, pa_bits=40)

        root = bytearray(audit.PAGE)
        struct.pack_into("<Q", root, 0, 0x2000 | 0b11 | (1 << 40))
        with self.assertRaisesRegex(ValueError, "output address exceeds selected"):
            audit.collect_table_pages(lambda address: bytes(root), 0x1000,
                                      pa_bits=40)

        pages = audit.one_page_fixture(leaf_descriptor=audit.make_page_descriptor(
            0x2000, memory_type="normal", permission="ro", executable=False))
        root = bytearray(pages[0x1000])
        struct.pack_into("<Q", root, 0, 0x2000 | 0b11 | (1 << 40))
        pages[0x1000] = bytes(root)
        with self.assertRaisesRegex(ValueError, "output address exceeds selected"):
            audit.decode_page_tables(pages, 0x1000, pa_bits=40)

    def test_table_decoder_checks_39_bit_virtual_range_and_pa_width(self):
        with self.assertRaisesRegex(ValueError, "39-bit TTBR0"):
            audit.validate_virtual_range(1 << 39, (1 << 39) + 4096)
        with self.assertRaisesRegex(ValueError, "physical address width"):
            audit.validate_physical_range((1 << 40), (1 << 40) + 4096, 40)

    def test_table_decoder_rejects_unknown_descriptors_and_attributes(self):
        pages = audit.one_page_fixture(leaf_descriptor=0x1000 | 0b10)
        with self.assertRaisesRegex(ValueError, "unknown .*descriptor"):
            audit.decode_page_tables(pages, 0x1000)
        pages = audit.one_page_fixture(leaf_descriptor=(0x2000 | 0b11 | (7 << 2)))
        with self.assertRaisesRegex(ValueError, "unsupported AttrIndx"):
            audit.decode_page_tables(pages, 0x1000)

    def test_table_decoder_requires_access_flag_and_expected_page_type(self):
        pages = audit.one_page_fixture(leaf_descriptor=0x2000 | 0b11)
        with self.assertRaisesRegex(ValueError, "access flag"):
            audit.decode_page_tables(pages, 0x1000)

    def test_table_decoder_rejects_physical_writable_executable_aliases(self):
        pages = audit.alias_fixture(writable_exec=True)
        with self.assertRaisesRegex(ValueError, "writable/executable alias"):
            audit.decode_page_tables(pages, 0x1000)

    def test_table_decoder_decodes_ro_xn_normal_page(self):
        pages = audit.one_page_fixture(leaf_descriptor=audit.make_page_descriptor(
            0x2000, memory_type="normal", permission="ro", executable=False))
        mappings = audit.decode_page_tables(pages, 0x1000)
        self.assertEqual(len(mappings), 1)
        self.assertEqual((mappings[0]["va"], mappings[0]["pa"]), (0, 0x2000))
        self.assertEqual(mappings[0]["memory_type"], "normal")
        self.assertEqual(mappings[0]["permission"], "ro")
        self.assertFalse(mappings[0]["executable"])

    def test_summary_comparison_requires_exact_independent_mapping_set(self):
        expected = [{"va": 0x1000, "pa": 0x2000, "memory_type": "normal",
                     "permission": "rx", "executable": True}]
        self.assertEqual(audit.compare_mapping_sets(expected, expected), expected)
        wrong = [dict(expected[0], permission="rw")]
        with self.assertRaisesRegex(ValueError, "mapping sets differ"):
            audit.compare_mapping_sets(expected, wrong)

    def test_task5_abi_keeps_output_private_and_documents_translation_geometry(self):
        abi = (ROOT / "src/arm64/phase2_mmu_abi.inc").read_text()
        self.assertIn("K18_MMU_PAGE_SHIFT", abi)
        self.assertIn("K18_MMU_VA_BITS", abi)
        self.assertIn("K18_MMU_OUT_TTBR0", abi)
        self.assertIn("K18_MMU_OUT_TCR", abi)
        self.assertIn("K18_MMU_OUT_MAIR", abi)

    def test_guest_contains_ro_metadata_stack_alias_regression(self):
        source = (ROOT / "src/arm64/mmu_table_test_kernel.S").read_text()
        self.assertIn(".Lfixture_metadata_stack_alias", source)
        self.assertIn(".Lverify_metadata_remains_ro", source)
        builder = (ROOT / "src/arm64/mmu_tables.S").read_text()
        self.assertIn("movz    x11, #0x0f03", builder.lower())


if __name__ == "__main__":
    unittest.main()
