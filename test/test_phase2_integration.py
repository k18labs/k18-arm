# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Phase2IntegrationTests(unittest.TestCase):
    def test_make_exposes_every_phase2_manifest_and_aggregate_gate(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        required = (
            "phase2-product", "phase2-builds", "phase2-check", "phase2-qemu-check",
            "phase2-https-product-check",
            "tools/phase2-build/mmio-probe.json", "tools/phase2-build/fdt-test.json",
            "tools/phase2-build/platform-test.json", "tools/phase2-build/memory-test.json",
            "tools/phase2-build/mmu-tables-test.json", "tools/phase2-build/mmu-test.json",
            "tools/phase2-build/clock-test.json", "qemu_mmio_map_probe.py",
            "qemu_fdt_smoke.py", "qemu_platform_smoke.py", "qemu_memory_smoke.py",
            "qemu_mmu_table_audit.py", "qemu_mmu_smoke.py", "qemu_clock_smoke.py",
            "--source-el", "--no-virtio-net", "--virtio-net",
        )
        for token in required:
            with self.subTest(token=token):
                self.assertIn(token, makefile)

    def test_clean_and_reproduce_cover_the_phase2_product_tree(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn('"build/phase2"', makefile)
        self.assertIn("sha256sum", makefile)
        self.assertIn("reproduce-check", makefile)

    def test_every_recipe_only_phase2_build_target_is_phony(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        target_names = (
            "phase2-build-mmio-probe", "phase2-build-fdt-test",
            "phase2-build-platform-test", "phase2-build-memory-test",
            "phase2-build-mmu-tables-test", "phase2-build-mmu-test",
            "phase2-build-clock-test",
        )
        phony_section = makefile.split(".PHONY:", 1)[1].split("\n\n", 1)[0]
        for target in target_names:
            with self.subTest(target=target):
                self.assertIn(target, phony_section)

    def test_ci_runs_the_same_clean_phase2_and_reproducibility_gates(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("bash tools/qemu-profile/build-strict-firmware.sh", workflow)
        self.assertIn("make clean && make phase2-check && make reproduce-check", workflow)

    def test_phase2_check_includes_all_live_network_acceptance_gates(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        phase2_check = makefile.split("phase2-check:", 1)[1].split("\n\n", 1)[0]
        for target in (
            "phase2-https-product-check", "phase2-ipv4-only-https-check",
            "phase2-dhcp-maintenance-check", "phase2-ipv6-https-check",
            "phase2-concurrent-https-product-check",
            "phase2-concurrent-https-cpu-matrix-check",
            "phase2-client-lifecycle-check",
        ):
            with self.subTest(target=target):
                self.assertIn(target, phase2_check)


if __name__ == "__main__":
    unittest.main()
