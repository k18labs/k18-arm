# SPDX-License-Identifier: Apache-2.0
"""Tests for the Phase 2 assembly product's strict and stock QEMU smoke gate."""

from pathlib import Path
import sys
import unittest
import json
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qemu_phase2_product_smoke as smoke


class Phase2ProductSmokeTests(unittest.TestCase):
    def test_runs_strict_success_then_stock_silent_rejection(self):
        with (mock.patch.object(smoke, "strict_boot", return_value=7) as strict,
              mock.patch.object(smoke.harness, "boot", return_value=b"boot") as boot):
            result = smoke.run(
                Path("product.efi"), Path("kernel.elf"), "strict-qemu",
                Path("strict.fd"), "stock-qemu", Path("stock.fd"), Path("vars.fd"),
            )

        self.assertEqual(result, ("strict profile: booted; FDT, platform, memory, MMU, and clock passed",
                                  "stock AAVMF: FDT_MISSING; remained silent and parked"))
        strict.assert_called_once_with(Path("product.efi"), Path("kernel.elf"), "strict-qemu",
                                       Path("strict.fd"), Path("vars.fd"))
        self.assertEqual(boot.call_count, 1)
        (stock_call,) = boot.call_args_list
        self.assertEqual(stock_call.args[2:5], (
            "stock-qemu", Path("stock.fd"), Path("vars.fd"),
        ))
        self.assertEqual(stock_call.kwargs["expected_markers"], smoke.harness.MARKERS[:3])
        self.assertEqual(stock_call.kwargs["forbidden_markers"],
                         (smoke.READY_MARKER,))
        self.assertTrue(stock_call.kwargs["require_halt"])

    def test_strict_boot_requires_loader_and_final_ready_markers(self):
        with mock.patch.object(smoke.harness, "boot", return_value=b"ready") as boot:
            result = smoke.strict_boot(Path("efi"), Path("kernel"), "qemu",
                                       Path("strict.fd"), Path("vars.fd"))
        self.assertEqual(result, 7)
        self.assertEqual(boot.call_args.args,
                         (Path("efi"), Path("kernel"), "qemu", Path("strict.fd"),
                          Path("vars.fd"), 30, 30))
        self.assertEqual(boot.call_args.kwargs["expected_markers"],
                         smoke.harness.MARKERS[:3] + (smoke.READY_MARKER,))
        self.assertEqual(boot.call_args.kwargs["forbidden_markers"],
                         (smoke.PRODUCT_LEASE_MARKER,))

    def test_product_manifest_links_network_runtime_and_excludes_test_objects(self):
        manifest = json.loads((ROOT / "tools/phase2-build/arm-product.json").read_text())
        sources = manifest["efi_sources"] + manifest["kernel_sources"]
        for source in (
            "src/arm64/dma.S", "src/arm64/virtio_mmio.S",
            "src/arm64/virtio_mmio_hw.S", "src/arm64/net_runtime.S",
            "src/arm64/net_l2.S", "src/arm64/net_ip.S",
            "src/arm64/net_udp.S", "src/arm64/net_dhcp.S",
            "src/arm64/net_dhcp_client.S",
        ):
            self.assertIn(source, sources)
        self.assertIn("K18_PRODUCT=1", manifest["defines"])
        self.assertFalse(any(source.startswith("test/") for source in sources))
        self.assertNotIn("src/arm64/kernel_mmu_test.S", sources)
        self.assertNotIn("K18_VIRTIO_HW_PROBE_TEST=1", manifest["defines"])

    def test_cli_requires_separate_strict_and_stock_firmware_inputs(self):
        source = (ROOT / "tools/qemu_phase2_product_smoke.py").read_text(encoding="utf-8")
        for argument in ("--strict-qemu", "--strict-firmware-code", "--stock-qemu",
                         "--stock-firmware-code", "--firmware-vars"):
            self.assertIn(argument, source)
