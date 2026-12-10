# SPDX-License-Identifier: Apache-2.0
"""Direct QEMU probe for CNTP PPI wake from a masked WFI."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FREQUENCIES = (62_500_000, 1_000_000_000)
PROFILES = (("el1", "virt,gic-version=2"),
            ("el2-handoff", "virt,gic-version=2,virtualization=on"))


class TimerWfiQemuTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang") and shutil.which("qemu-system-aarch64"),
                         "requires aarch64 Clang and qemu-system-aarch64")
    def test_physical_timer_ppi_wakes_wfi_at_supported_counter_rates(self):
        with tempfile.TemporaryDirectory(prefix="k18-timer-wfi-") as directory:
            image = Path(directory) / "timer_wfi_smoke.elf"
            compile_result = subprocess.run([
                shutil.which("clang"), "--target=aarch64-none-elf", "-fintegrated-as",
                "-nostdlib", "-fuse-ld=lld", "-Wl,--build-id=none",
                "-Wl,-T,test/timer_wfi_smoke.ld", "test/timer_wfi_smoke.S",
                "-o", str(image),
            ], cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(compile_result.returncode, 0,
                             compile_result.stdout + compile_result.stderr)

            for profile, machine in PROFILES:
                for frequency in FREQUENCIES:
                    with self.subTest(profile=profile, counter_frequency=frequency):
                        try:
                            result = subprocess.run([
                                shutil.which("qemu-system-aarch64"),
                                "-machine", machine, "-cpu", "cortex-a57",
                                "-global", f"arm-cpu.cntfrq={frequency}",
                                "-smp", "1", "-m", "128M", "-nographic",
                                "-monitor", "none", "-semihosting-config",
                                "enable=on,target=native", "-device",
                                f"loader,file={image},cpu-num=0",
                            ], cwd=ROOT, capture_output=True, text=True, timeout=8)
                        except subprocess.TimeoutExpired as error:
                            output = (error.stdout or b"").decode(errors="replace")
                            self.fail(f"QEMU WFI timer did not wake in {profile} at {frequency} Hz: {output}")
                        output = result.stdout + result.stderr
                        self.assertEqual(result.returncode, 0, output)
                        self.assertIn("TIMER_WFI_PPI_PASS", output)


if __name__ == "__main__":
    unittest.main()
