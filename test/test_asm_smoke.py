import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tools/qemu_asm_smoke.py"
MARKERS = (
    "K18 ARM assembly UEFI entry",
    "K18 ARM assembly kernel stub",
    "K18 ARM EFI_SUCCESS",
)


class AssemblySmokeTests(unittest.TestCase):
    def run_build_command(self, *command):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def build_image(self, build):
        return self.run_build_command("make", "asm-smoke", f"BUILD={build}")

    def test_efi_image_has_arm64_efi_subsystem_and_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            self.build_image(build)
            headers = self.run_build_command("llvm-readobj", "--file-headers", build / "BOOTAA64.EFI")
            self.assertRegex(headers, r"Machine: IMAGE_FILE_MACHINE_ARM64 \(0xAA64\)")
            self.assertRegex(headers, r"Subsystem: IMAGE_SUBSYSTEM_EFI_APPLICATION \(0xA\)")
            entry_rva = re.search(r"AddressOfEntryPoint: (0x[\da-f]+)", headers, re.IGNORECASE)
            self.assertIsNotNone(entry_rva, headers)
            self.assertGreater(int(entry_rva[1], 16), 0)
            link_map = (build / "BOOTAA64.map").read_text()
            entry = re.search(r"^\s*entry point at\s+(\w+:\w+)", link_map, re.MULTILINE)
            self.assertIsNotNone(entry, link_map)
            self.assertRegex(link_map, rf"(?m)^\s*{re.escape(entry[1])}\s+efi_main\s")

    def test_efi_image_has_no_c_runtime_or_imports(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            output = self.build_image(build)
            link_command = next((line for line in output.splitlines() if "/entry:efi_main" in line), "")
            arguments = shlex.split(link_command)
            response = build / "BOOTAA64.rsp"
            self.assertCountEqual(arguments[1:], [
                "/machine:arm64", "/subsystem:efi_application", "/entry:efi_main",
                "/nodefaultlib", "/timestamp:0", f"/map:{build / 'BOOTAA64.map'}",
                f"/out:{build / 'BOOTAA64.EFI'}", f"@{response}",
            ])
            expected_objects = {"uefi_smoke.obj", "kernel_smoke.obj"}
            self.assertCountEqual(
                shlex.split(response.read_text()), [str(build / name) for name in expected_objects]
            )
            link_map = (build / "BOOTAA64.map").read_text()
            self.assertEqual(set(re.findall(r"[\w.-]+\.obj\b", link_map)), expected_objects)
            imports = self.run_build_command("llvm-readobj", "--coff-imports", build / "BOOTAA64.EFI")
            self.assertNotRegex(imports, r"(?im)\b(?:Import|DelayImport)\s*\{|\.dll\b")

    def test_qemu_asm_smoke_requires_all_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            for name in ("image.efi", "code.fd", "vars.fd"):
                (directory / name).touch()
            fake_qemu = directory / "qemu"
            fake_qemu.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys, time\n"
                "sys.stdout.write(os.environ['FAKE_QEMU_OUTPUT'])\n"
                "sys.stdout.flush()\n"
                "if os.environ['FAKE_QEMU_MODE'] == 'wait':\n"
                "    time.sleep(10)\n"
                "sys.exit(9)\n"
            )
            fake_qemu.chmod(0o755)
            command = [
                sys.executable, HARNESS, "--efi", directory / "image.efi",
                "--qemu", fake_qemu, "--firmware-code", directory / "code.fd",
                "--firmware-vars", directory / "vars.fd",
                "--startup-timeout", "1", "--output-timeout", "0.2",
            ]
            cases = []
            for mask in range(8):
                markers = [marker for bit, marker in enumerate(MARKERS) if mask & (1 << bit)]
                cases.append((f"marker subset {mask}", markers, "wait", mask == 7))
            cases.extend((
                ("early exit", ["firmware diagnostic", MARKERS[0]], "exit", False),
                ("near match", [*MARKERS[:2], MARKERS[2] + " invalid"], "wait", False),
            ))
            for name, lines, mode, complete in cases:
                with self.subTest(name=name):
                    output = "".join(f"{line}\r\n" for line in lines)
                    result = subprocess.run(
                        command, capture_output=True, text=True, timeout=5,
                        env={**os.environ, "FAKE_QEMU_OUTPUT": output, "FAKE_QEMU_MODE": mode},
                    )
                    self.assertEqual(result.returncode, 0 if complete else 1, result.stderr)
                    if complete:
                        for marker in MARKERS:
                            self.assertIn(marker, result.stdout)
                    else:
                        self.assertIn("missing boot markers", result.stderr)
                        for line in lines:
                            self.assertIn(line, result.stderr)


if __name__ == "__main__":
    unittest.main()
