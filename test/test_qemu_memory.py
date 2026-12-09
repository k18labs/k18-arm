# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qemu_memory_smoke as memory


class QemuMemoryBuildTests(unittest.TestCase):
    def test_live_profile_requires_exact_missing_or_bounded_copy_shape(self):
        self.assertEqual(memory.validate_live_fdt_profile(0, 0, 3),
                         "FDT_MISSING (strict rejection)")
        self.assertEqual(memory.validate_live_fdt_profile(0x4ECF9000, 0x1DFD, 0),
                         "bounded loader-owned DTB copy")
        for address, size, status in (
            (0x40000000, 4096, 3),
            (0, 0, 0),
            (0x40000001, 4096, 0),
            (0x40000000, 39, 0),
            (0x40000000, 256 * 1024 + 1, 0),
            ((1 << 64) - 4096, 4097, 0),
        ):
            with self.subTest(address=address, size=size, status=status):
                with self.assertRaises(RuntimeError):
                    memory.validate_live_fdt_profile(address, size, status)

    def test_manifest_contains_only_assembly_runtime(self):
        manifest = json.loads((ROOT / "tools/phase2-build/memory-test.json").read_text())
        sources = manifest["efi_sources"] + manifest["kernel_sources"]
        self.assertTrue(sources)
        self.assertTrue(all(path.endswith(".S") for path in sources))
        self.assertIn("src/arm64/memory_init.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/page_alloc.S", manifest["kernel_sources"])
        self.assertIn("src/arm64/memory_test_kernel.S", manifest["kernel_sources"])

    def test_guest_source_checks_allocation_zeroing_and_exhaustion(self):
        source = (ROOT / "src/arm64/memory_test_kernel.S").read_text()
        self.assertIn("k18_memory_init", source)
        self.assertIn("k18_page_alloc", source)
        self.assertIn(".Lcaller_state", source)
        self.assertIn("K18_MEMORY_STATUS_CAPACITY", source)
        self.assertIn("0xfffffffffffff000", source)
        self.assertIn("0x0010000000000000", source)
        self.assertIn("mov     x0, #7", source)
        self.assertIn("K18_MEMORY_TEST_FIXTURES", source)
        self.assertIn("K18_MEMORY_TEST_ZERO_CHECK", source)

    def test_memory_state_is_exact_fixed_capacity_size(self):
        abi = (ROOT / "src/arm64/phase2_memory_abi.inc").read_text()
        self.assertIn("K18_MEMORY_MAX_ROWS,            512", abi)
        self.assertIn("K18_MEMORY_STATE_BYTES,         (K18_MEMORY_DESCRIPTOR_OFFSET + K18_MEMORY_MAX_ROWS * 24)", abi)
        self.assertEqual(64 + 512 * 16 + 512 * 24, 20544)

    def test_memory_abi_uses_aligned_64_bit_fields_and_32_bit_row_count(self):
        abi = (ROOT / "src/arm64/phase2_memory_abi.inc").read_text()
        source = (ROOT / "src/arm64/memory_init.S").read_text()
        self.assertIn("K18_MEMORY_DESCRIPTOR_COUNT,    20", abi)
        self.assertIn("K18_MEMORY_EXTENT_COUNT_OFFSET, 16", abi)
        self.assertIn("str     w26, [x21, #K18_MEMORY_DESCRIPTOR_COUNT]", source)
        self.assertIn("str     w28, [x21, #K18_MEMORY_EXTENT_COUNT_OFFSET]", source)
        self.assertNotIn("str     x26, [x21, #K18_MEMORY_DESCRIPTOR_COUNT]", source)

    def test_qmp_result_is_compared_with_map_and_final_guest_extent_table(self):
        map_blob = memory.main_fixture_map()
        result_blob = memory.RESULT.pack(
            memory.RESULT_MAGIC, 1, 1, 17, 0, 0,
            0x40010000, 120, 40, 0x40020000, 0x41004000, 0x4000,
            0x41008000, 1, 1, 0, 0, 2, 3,
            0x41009000, 0x7000, 0x41000000,
            0x41000000, 0x41002000, 0x41004000, 0x41010000)
        result = memory.decode_result(result_blob)
        self.assertEqual(result["extent_count"], 0)
        state_blob = bytearray(64 + memory.MAX_EXTENTS * 16)
        struct.pack_into("<I", state_blob, 16, 0)
        self.assertEqual(memory.compare_guest(result, map_blob, bytes(state_blob)), [])

    def test_same_length_but_wrong_qmp_map_bytes_are_rejected(self):
        wrong = bytearray(memory.main_fixture_map())
        struct.pack_into("<I", wrong, 40, 7)
        result_blob = memory.RESULT.pack(
            memory.RESULT_MAGIC, 1, 1, 17, 0, 0,
            0x40010000, 120, 40, 0x40020000, 0x41004000, 0x4000,
            0x41008000, 1, 1, 0, 0, 2, 3,
            0x41009000, 0x7000, 0x41000000,
            0x41000000, 0x41002000, 0x41004000, 0x41010000)
        result = memory.decode_result(result_blob)
        state_blob = bytes(64 + memory.MAX_EXTENTS * 16)
        with self.assertRaisesRegex(ValueError, "independent fixture encoding"):
            memory.compare_guest(result, bytes(wrong), state_blob)


if __name__ == "__main__":
    unittest.main()
