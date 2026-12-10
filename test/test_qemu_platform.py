# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
from pathlib import Path
import sys
import struct
import unittest
import os
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import qemu_mmio_map_probe
import qemu_platform_smoke
from mk_platform_fixture import fixture_cases, render


class PlatformActivationTests(unittest.TestCase):
    def test_dma_coherency_fixtures_cover_authorization_and_malformed_ancestry(self):
        cases = {entry[0]: entry for entry in fixture_cases()}
        expected = {
            "dma_coherent_direct": (0, 1),
            "dma_coherent_ancestor": (0, 1),
            "dma_coherent_repeated_ancestor": (0, 1),
            "dma_interconnect_override": (0, 0),
            "dma_interconnect_ancestor_override": (0, 0),
            "dma_coherency_unknown": (0, 0),
            "dma_noncoherent": (0, 0),
            "dma_coherent_malformed_value": (5, 0),
            "dma_coherent_duplicate": (5, 0),
            "dma_coherency_conflict": (5, 0),
            "dma_parent_out_of_range": (5, 0),
            "dma_parent_cycle": (5, 0),
        }
        self.assertTrue(expected.keys() <= cases.keys())
        for name, (status, coherent_mask) in expected.items():
            with self.subTest(case=name):
                self.assertEqual(cases[name][2], status)
                self.assertEqual(cases[name][7], coherent_mask)

    def test_wrapper_qemu_path_is_normalized_before_temp_cwd(self):
        import qemu_platform_smoke as platform
        original = Path.cwd()
        with tempfile.TemporaryDirectory() as parent, tempfile.TemporaryDirectory() as child:
            executable = Path(parent) / "fake-qemu"
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
            try:
                os.chdir(parent)
                with patch.dict(os.environ, {"K18_QEMU": "./fake-qemu"}):
                    env = platform.wrapper_environment()
                    os.chdir(child)
                    self.assertEqual(Path(env["K18_QEMU"]), executable.resolve())
                    self.assertTrue(Path(env["K18_QEMU"]).is_file())
            finally:
                os.chdir(original)

    def test_compact_assembly_fixture_matrix_is_reproducible(self):
        checked_in = ROOT / "src" / "arm64" / "platform_fixture.inc"
        self.assertEqual(checked_in.read_text(encoding="ascii"), render())
        self.assertEqual(
            [(name, status) for name, _blob, status, _virtio, _reservations, _timer,
             _map, _coherent_mask, _parent_corruption
             in fixture_cases()],
            [("valid", 0), ("alternate_virtio_base", 0),
             ("no_virtio", 0), ("unaligned_64bit_cells", 0),
             ("no_pl011", 8), ("disabled_pl011", 8),
             ("duplicate_pl011", 8), ("malformed_reg", 5),
             ("malformed_interrupts", 5), ("duplicate_virtio", 8),
             ("out_of_range_virtio", 8), ("multiple_virtio", 0),
             ("zero_spi_valid", 0), ("bad_spi_number", 5),
             ("bad_trigger_flags", 5), ("last_virtio_window", 0),
             ("wrong_virtio_length", 8), ("beyond_virtio_aperture", 8),
             ("uart_rounded_mmio_gap", 7),
             ("uart_adjacent_mmio", 0), ("uart_conflicting_ram_descriptor", 7),
             ("uart_rounded_virtio_overlap", 8), ("memory_map_mismatch", 8),
             ("memory_overlaps_mmio", 8), ("memory_contains_type9_fdt", 0),
             ("memory_contains_unusable_fdt_pages", 8),
             ("memory_contains_acpi_nvs_fdt_pages", 8),
             ("memory_contains_mmio_fdt_pages", 8),
             ("memory_contains_unknown_fdt_pages", 8), ("malformed_memory_reg", 5),
             ("memreserve_entry", 0), ("static_reserved_memory", 0),
             ("dynamic_reserved_memory", 8), ("reserved_missing_ranges", 8),
             ("reserved_memory_cell_mismatch", 8),
             ("single_timer", 0), ("duplicate_timer", 8),
             ("timer_missing_gic", 8), ("timer_bad_parent", 8),
             ("timer_bad_ppi", 8), ("timer_short_interrupts", 5),
             ("gic_missing_ranges", 5), ("gic_overlap", 8),
             ("gic_unaligned", 8), ("gic_bad_cells", 8),
             ("gic_duplicate_phandle", 5), ("duplicate_gic", 8),
             ("gic_mmio_unproven", 7),
             ("one_cell_reg_tuples", 0), ("unsupported_root_cells", 8),
             ("wrong_root_profile", 8), ("singleton_root_profile", 0),
             ("root_profile_extra_entry", 8),
             ("nonidentity_device_bus", 8), ("identity_device_bus", 0),
             ("missing_bus_ranges", 8), ("one_cell_identity_bus", 0),
             ("disabled_identity_bus", 8), ("reservation_list_overflow", 8),
             ("device_bus_zero_address_cells", 8), ("device_bus_three_address_cells", 8),
             ("device_bus_zero_size_cells", 8),
             ("dma_coherent_direct", 0), ("dma_coherent_ancestor", 0),
             ("dma_coherent_repeated_ancestor", 0),
             ("dma_interconnect_override", 0),
             ("dma_interconnect_ancestor_override", 0),
             ("dma_coherency_unknown", 0), ("dma_noncoherent", 0),
             ("dma_coherent_malformed_value", 5),
             ("dma_coherent_duplicate", 5),
             ("dma_coherency_conflict", 5),
             ("dma_parent_out_of_range", 5), ("dma_parent_cycle", 5),
             ("smp_valid_psci", 0), ("smp_active_disabled_psci", 0),
             ("smp_missing_psci_method", 5),
             ("smp_bad_cpu_widths", 5), ("smp_duplicate_mpidr", 5),
             ("smp_bad_cpu_reg", 5), ("smp_too_many_cpus", 8),
             ("smp_valid_smc", 0), ("smp_disabled_psci", 8),
             ("smp_disabled_psci_single_cpu", 0),
             ("smp_disabled_cpu_container", 0),
             ("smp_disabled_cpu", 0),
             ("smp_missing_boot_cpu", 5), ("smp_duplicate_psci", 5),
             ("smp_missing_enable_method", 8), ("smp_unknown_conduit", 8),
             ("smp_boot_last", 0), ("smp_timer_two_cpu", 0),
             ("smp_timer_bad_cpu_mask", 8)],
        )

    def test_live_profile_decoder_rejects_unsupported_consumed_cell_counts(self):
        cases = {name: blob for name, blob, *_ in fixture_cases()}
        for name, error in (
            ("unsupported_root_cells", "unsupported root cell widths"),
            ("device_bus_zero_address_cells", "unsupported child bus cell widths"),
            ("device_bus_three_address_cells", "unsupported child bus cell widths"),
            ("device_bus_zero_size_cells", "unsupported child bus cell widths"),
        ):
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, error):
                qemu_platform_smoke.decode_platform_fdt(cases[name])

    def test_independent_dma_coherency_decoder_uses_only_candidate_ancestry(self):
        fixtures = {name: blob for name, blob, *_ in fixture_cases()}
        expected_masks = {
            "dma_coherent_direct": 1,
            "dma_coherent_ancestor": 1,
            "dma_coherent_repeated_ancestor": 1,
            "dma_interconnect_override": 0,
            "dma_interconnect_ancestor_override": 0,
            "dma_coherency_unknown": 0,
            "dma_noncoherent": 0,
        }
        for name, expected in expected_masks.items():
            with self.subTest(case=name):
                nodes = qemu_platform_smoke._decode_fdt_nodes(fixtures[name])
                self.assertEqual(qemu_platform_smoke._decode_dma_coherent_mask(nodes), expected)
        ancestor_override_nodes = qemu_platform_smoke._decode_fdt_nodes(
            fixtures["dma_interconnect_ancestor_override"])
        virtio = next(node for node in ancestor_override_nodes
                      if node["props"].get("compatible") == b"virtio,mmio\0")
        self.assertNotIn("interconnects", virtio["props"])
        self.assertNotIn("interconnect-names", virtio["props"])
        bus = ancestor_override_nodes[virtio["parent"]]
        self.assertEqual(bus["props"].get("interconnect-names"), b"dma-mem\0")
        for name, error in (
            ("dma_coherent_malformed_value", "zero-length marker"),
            ("dma_coherency_conflict", "conflicting DMA coherency"),
            ("dma_coherent_duplicate", "duplicate FDT property"),
        ):
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, error):
                nodes = qemu_platform_smoke._decode_fdt_nodes(fixtures[name])
                qemu_platform_smoke._decode_dma_coherent_mask(nodes)

    def test_fixture_has_valid_64bit_reg_at_four_mod_eight_offset(self):
        fixtures = dict((name, blob) for name, blob, _status, _virtio, _reservations, _timer,
                        _map, _coherent_mask, _parent_corruption
                        in fixture_cases())
        uart_reg = struct.pack(">QQ", 0x09000000, 0x1000)
        offset = fixtures["unaligned_64bit_cells"].index(uart_reg)
        self.assertEqual(offset & 7, 4)

    def test_live_qemu_pl011_candidate_is_not_authorized_without_mmio_descriptor(self):
        report = {"descriptors": [], "ram": [(0x40000000, 0x50000000)]}
        with self.assertRaisesRegex(ValueError, "lacks full MMIO descriptor coverage"):
            qemu_mmio_map_probe.prove_coverage(
                [("pl011", 0x09000000, 0x1000)], report)

    def test_unclassified_gap_does_not_count_as_mmio(self):
        report = {
            "descriptors": [{"start": 0x09000000, "end": 0x09000800, "type": 11}],
            "ram": [],
        }
        with self.assertRaisesRegex(ValueError, "full MMIO descriptor coverage"):
            qemu_mmio_map_probe.prove_coverage(
                [("pl011", 0x09000000, 0x1000)], report)

    def test_task3_map_proof_scans_late_overlapping_non_mmio_descriptors(self):
        report = {"descriptors": [
            {"start": 0x09000000, "end": 0x09001000, "type": 11},
            {"start": 0x09000800, "end": 0x09001000, "type": 9},
        ], "ram": []}
        with self.assertRaisesRegex(ValueError, "non-MMIO descriptor"):
            qemu_platform_smoke.prove_task3_uart_coverage(
                (0x09000000, 0x1000), report)

    def test_ram_overlap_blocks_even_when_mmio_row_also_covers(self):
        report = {
            "descriptors": [{"start": 0x09000000, "end": 0x09001000, "type": 11}],
            "ram": [(0x09000000, 0x09001000)],
        }
        with self.assertRaisesRegex(ValueError, "overlaps RAM"):
            qemu_mmio_map_probe.prove_coverage(
                [("pl011", 0x09000000, 0x1000)], report)

    def test_contiguous_mmio_descriptors_cover_rounded_window(self):
        report = {
            "descriptors": [
                {"start": 0x09000000, "end": 0x09000800, "type": 11},
                {"start": 0x09000800, "end": 0x09001000, "type": 11},
            ],
            "ram": [],
        }
        result = qemu_mmio_map_probe.prove_coverage(
            [("pl011", 0x09000020, 0x100)], report)
        self.assertEqual(result[0]["rounded"], (0x09000000, 0x09001000))
        self.assertEqual(result[0]["status"], "approved")

    def test_platform_smoke_uses_ram_qmp_result_not_failure_uart(self):
        self.assertEqual(qemu_platform_smoke.RESULT_SIZE, 128)
        self.assertIn("k18_platform_test_result", qemu_platform_smoke.RESULT_SYMBOL)
        source = (ROOT / "src" / "arm64" / "platform_test_kernel.S").read_text()
        self.assertNotIn("k18_pl011_write", source)
        self.assertIn("k18_platform_discover", source)
        self.assertIn("K18_PLATFORM_STATUS_BOOT_INFO", source)
        self.assertLess(source.index("tst     x19, #(BOOT_INFO_ALIGN-1)"),
                        source.index("ldr     x20, [x19, #FDT_OFFSET]"))

    def test_ram_result_layout_keeps_live_fields_at_abi_offsets(self):
        uart_base, uart_bytes = 0x1122334455667788, 0x8877665544332211
        output_ptr = 0x1020304050607080
        qtail = (0x0102030405060708, 0x1112131415161718,
                 0x2122232425262728, 0x3132333435363738,
                 0x4142434445464748)
        blob = qemu_platform_smoke.RESULT.pack(
            qemu_platform_smoke.MAGIC, *range(1, 10), uart_base, uart_bytes,
            0x61626364, 0x71727374, 0x81828384, 0x91929394,
            output_ptr, *qtail)
        self.assertEqual(len(blob), 128)
        self.assertEqual(struct.unpack_from("<Q", blob, 48)[0], uart_base)
        self.assertEqual(struct.unpack_from("<Q", blob, 56)[0], uart_bytes)
        self.assertEqual(struct.unpack_from("<I", blob, 64)[0], 0x61626364)
        self.assertEqual(struct.unpack_from("<I", blob, 68)[0], 0x71727374)
        self.assertEqual(struct.unpack_from("<I", blob, 72)[0], 0x81828384)
        self.assertEqual(struct.unpack_from("<I", blob, 76)[0], 0x91929394)
        self.assertEqual(struct.unpack_from("<Q", blob, 80)[0], output_ptr)
        self.assertEqual(struct.unpack_from("<Q", blob, 88)[0], qtail[0])
        self.assertEqual(struct.unpack_from("<Q", blob, 120)[0], qtail[-1])
        decoded = qemu_platform_smoke.decode_result_record(blob)
        self.assertEqual([decoded[k] for k in ("version", "status", "live_status",
                                               "fixtures", "failure_stage", "expected",
                                               "actual", "timer_expected", "map_case")],
                         list(range(1, 10)))
        self.assertEqual(decoded["live_uart_base"], uart_base)
        self.assertEqual(decoded["live_uart_bytes"], uart_bytes)
        self.assertEqual(decoded["live_virtio_count"], 0x61626364)
        self.assertEqual(decoded["live_flags"], 0x71727374)
        self.assertEqual(decoded["live_reservations"], 0x81828384)
        self.assertEqual(decoded["live_timer_node"], 0x91929394)
        self.assertEqual(decoded["live_output_address"], output_ptr)
        self.assertEqual(decoded["live_fdt_address"], qtail[0])
        self.assertEqual(decoded["live_descriptor_bytes"], qtail[-1])

    def test_task3_fdt_decoder_skips_disabled_and_allows_zero_virtio(self):
        fixtures = {name: blob for name, blob, *_ in fixture_cases()}
        no_virtio = qemu_platform_smoke.decode_platform_fdt(fixtures["no_virtio"])
        self.assertEqual(no_virtio, [("pl011", 0x09000000, 0x1000)])
        disabled_pl011 = qemu_platform_smoke.decode_platform_fdt(
            fixtures["disabled_pl011"])
        self.assertNotIn("pl011", [kind for kind, _base, _size in disabled_pl011])
        disabled_bus = qemu_platform_smoke.decode_platform_fdt(
            fixtures["disabled_identity_bus"])
        self.assertNotIn("pl011", [kind for kind, _base, _size in disabled_bus])

    def test_bounded_live_output_matches_independent_fdt_and_map_decode(self):
        name, fdt, *_rest = fixture_cases()[0]
        self.assertEqual(name, "valid")
        descriptor = struct.Struct("<I4xQQQQ")
        memory_map = bytearray(b"".join(
            descriptor.pack(kind, base, 0, pages, 0)
            for kind, base, pages in (
                (11, 0x09000000, 1), (7, 0x40000000, 0xf454),
                (9, 0x4f454000, 2), (7, 0x4f456000, 0x0baa),
            )
        ))
        output = bytearray(1824)
        struct.pack_into("<I", output, 8, 4)
        struct.pack_into("<I", output, 16, 7)
        struct.pack_into("<QQ", output, 24, 0x09000000, 0x1000)
        struct.pack_into("<I", output, 40, 1)
        struct.pack_into("<I", output, 48, 1)
        struct.pack_into("<QQ", output, 64, 0x0A000000, 0x200)
        summary = {"live_uart_base": 0x09000000, "live_uart_bytes": 0x1000,
                   "live_virtio_count": 1, "live_flags": 7,
                   "live_reservations": 0, "live_timer_node": 0}
        verified = qemu_platform_smoke.compare_live_discovery(
            fdt, bytes(memory_map), 40, bytes(output), summary)
        self.assertEqual(verified["uart"], (0x09000000, 0x1000))
        self.assertEqual(verified["virtio"], [(0x0A000000, 0x200)])
        self.assertEqual(verified["memory"], (0x40000000, 0x10000000))
        for kind in (8, 10, 11, 0xFFFFFFFF):
            with self.subTest(descriptor_type=kind):
                struct.pack_into("<I", memory_map, 80, kind)
                with self.assertRaisesRegex(ValueError, "memory interval overlaps a non-RAM"):
                    qemu_platform_smoke.compare_live_discovery(
                        fdt, bytes(memory_map), 40, bytes(output), summary)
        struct.pack_into("<I", memory_map, 80, 9)
        struct.pack_into("<Q", output, 24, 0x09001000)
        with self.assertRaisesRegex(ValueError, "UART interval differs"):
            qemu_platform_smoke.compare_live_discovery(
                fdt, bytes(memory_map), 40, bytes(output), summary)


if __name__ == "__main__":
    unittest.main()
