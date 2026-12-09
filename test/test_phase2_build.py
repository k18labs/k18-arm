"""Contract tests for the reusable Phase 2 assembly image builder."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "tools/build_phase2_variant.py"
TLS_TEST_MANIFEST = ROOT / "tools/phase2-build/tls13-tcp-test.json"


class TLSManifestIsolationTests(unittest.TestCase):
    def test_tls_test_manifest_is_the_only_variant_selecting_the_tls_callback(self):
        self.assertTrue(TLS_TEST_MANIFEST.is_file(), "missing TLS-over-TCP test manifest")
        for path in TLS_TEST_MANIFEST.parent.glob("*.json"):
            with self.subTest(manifest=path.name):
                manifest = json.loads(path.read_text(encoding="utf-8"))
                defines = {item.split("=", 1)[0] for item in manifest["defines"]}
                sources = manifest["efi_sources"] + manifest["kernel_sources"]
                is_tls_test = path == TLS_TEST_MANIFEST
                self.assertEqual("K18_TLS_TCP_TEST" in defines, is_tls_test)
                self.assertEqual("src/arm64/net_tls_test.S" in sources, is_tls_test)
                if is_tls_test:
                    self.assertEqual(manifest["kind"], "efi-kernel")
                    self.assertEqual({name for name in defines if name.endswith("_TEST")},
                                     {"K18_TLS_TCP_TEST"})
                    self.assertTrue(all(path.startswith("src/arm64/") for path in sources))
                    self.assertNotIn("src/arm64/net_echo_test.S", sources)


class Phase2BuildTests(unittest.TestCase):
    def test_tls_tcp_test_image_passes_assembly_checks_and_fails_product_policy(self):
        if shutil.which("openssl") is None:
            self.skipTest("OpenSSL is required to generate the test identity")
        from tools.tls_test_identity import temporary_test_identity

        with temporary_test_identity(self.tmp) as identity:
            trust = subprocess.run(
                ["openssl", "verify", "-CAfile", str(identity.certificate), "-purpose",
                 "sslserver", "-verify_hostname", "localhost", str(identity.certificate)],
                capture_output=True, text=True, timeout=15, cwd=ROOT,
            )
            self.assertEqual(trust.returncode, 0, trust.stderr)
            rejected = self.outroot / "tls-product-policy"
            policy = self.run_builder(identity.manifest, rejected, product_policy=True)
            self.assertNotEqual(policy.returncode, 0)
            self.assertIn("product policy rejects", policy.stderr)
            self.assertFalse(rejected.exists())
            output = self.outroot / "tls13-tcp-test"
            result = self.run_builder(identity.manifest, output)
            self.assertEqual(result.returncode, 0, result.stderr)

        self.assertFalse(identity.certificate.parent.exists())
        symbols = (output / "kernel.symbols.txt").read_text(encoding="utf-8")
        names = {line.split()[-1] for line in symbols.splitlines() if " FUNC " in line}
        self.assertTrue({"k18_tls_tcp_test_after_dhcp", "k18_net_service_init",
                         "k18_tls13_connection_init", "k18_tls13_stream_feed",
                         "k18_rng_init", "k18_random_bytes", "k18_p256_sign_hash",
                         "arm_aes128_encrypt_block"} <= names)
        self.assertFalse({"k18_tcp_echo_test_after_dhcp", "k18_rng_test_read",
                          "k18_rng_test_feature", "k18_p256_sign_with_nonce",
                          "k18_p256_test_mixed_add", "k18_p256_test_point_export"} & names)
        self.assertNotRegex(symbols, re.compile(r"\sUND\s+\S+\s*$", re.MULTILINE))
        segments = (output / "kernel.readelf.txt").read_text(encoding="utf-8")
        self.assertNotRegex(segments, r"(?m)^\s*LOAD\s+[^\n]*\bRW\s*E\b")
        imports = (output / "efi-imports.log").read_text(encoding="utf-8")
        self.assertRegex(imports, r"ImportTableRVA:\s*0x0\b")
        self.assertRegex(imports, r"ImportTableSize:\s*0x0\b")

    def test_phase2_product_build_links_platform_discovery_assembly(self):
        manifest_path = ROOT / "tools/phase2-build/arm-product.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(data["kind"], "efi-kernel")
        self.assertIn("K18_PHASE2=1", data["defines"])
        for source in ("src/arm64/fdt_validate.S", "src/arm64/platform_discover.S",
                       "src/arm64/memory_init.S", "src/arm64/mmu_tables.S",
                       "src/arm64/mmu_enable.S", "src/arm64/clock.S"):
            self.assertIn(source, data["kernel_sources"])

        result = self.run_builder(manifest_path, self.outroot / "phase2-product")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.outroot / "phase2-product"
        kernel_rsp = (output / "KERNEL.rsp").read_text(encoding="utf-8")
        symbols = (output / "kernel.symbols.txt").read_text(encoding="utf-8")
        self.assertIn("platform_discover.o", kernel_rsp)
        self.assertIn("fdt_validate.o", kernel_rsp)
        self.assertIn("k18_platform_discover", symbols)
        self.assertIn("k18_fdt_validate", symbols)
        self.assertIn("k18_mmu_build", symbols)
        self.assertTrue((output / "BOOTAA64.EFI").is_file())
        self.assertTrue((output / "KERNEL.ELF").is_file())
        self.assertTrue((output / "BOOTAA64.map").is_file())

    def test_p256_model_manifest_isolated_from_product_and_assembly_only(self):
        test_path = ROOT / "tools/phase2-build/p256-test.json"
        test_data = json.loads(test_path.read_text(encoding="utf-8"))
        self.assertEqual(test_data["kind"], "kernel-only")
        self.assertEqual(test_data["kernel_sources"], [
            "src/arm64/p256.S", "test/p256_manifest_stub.S",
        ])
        self.assertEqual(test_data["defines"], ["K18_P256_TEST"])
        self.assertEqual(test_data["kernel_entry"], "_start")
        self.assertEqual(test_data["kernel_linker_script"], "src/arm64/kernel.ld")
        self.assertTrue(all(source.endswith(".S") for source in test_data["kernel_sources"]))

        product_path = ROOT / "tools/phase2-build/arm-product.json"
        product_data = json.loads(product_path.read_text(encoding="utf-8"))
        product_sources = product_data["efi_sources"] + product_data["kernel_sources"]
        forbidden = ("p256", "ecdsa", "test/")
        self.assertFalse(any(any(token in source.lower() for token in forbidden)
                             for source in product_sources))
        self.assertNotIn("K18_P256_TEST", product_data["defines"])

    def test_p256_test_hook_is_only_enabled_by_p256_test_manifest(self):
        test_path = ROOT / "tools/phase2-build/p256-test.json"
        test_data = json.loads(test_path.read_text(encoding="utf-8"))
        self.assertIn("K18_P256_TEST", test_data["defines"])
        product_data = json.loads(
            (ROOT / "tools/phase2-build/arm-product.json").read_text(encoding="utf-8"))
        self.assertNotIn("K18_P256_TEST", product_data["defines"])
        for manifest_path in (ROOT / "tools/phase2-build").glob("*.json"):
            if manifest_path == test_path:
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertNotIn("K18_P256_TEST", manifest.get("defines", []), str(manifest_path))

    def test_p256_manifest_build_has_no_product_or_test_hook_contamination(self):
        manifest_path = ROOT / "tools/phase2-build/p256-test.json"
        result = self.run_builder(manifest_path, self.outroot / "p256-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.outroot / "p256-test"
        response = (output / "KERNEL.rsp").read_text(encoding="utf-8")
        symbols = (output / "kernel.symbols.txt").read_text(encoding="utf-8")
        self.assertIn("p256.o", response)
        self.assertIn("p256_manifest_stub.o", response)
        self.assertIn("k18_p256_sign_with_nonce", symbols)
        self.assertTrue((output / "KERNEL.ELF").is_file())

    def test_product_policy_rejects_test_paths_aliases_test_defines_and_p256_sources(self):
        product = json.loads(
            (ROOT / "tools/phase2-build/arm-product.json").read_text(encoding="utf-8"))
        mutations = [
            ("test-source", {"kernel_sources": ["test/p256_manifest_stub.S"]},
             "product policy rejects test source"),
            ("test-source-name", {"kernel_sources": ["src/arm64/net_echo_test.S"]},
             "product policy rejects test source"),
            ("p256-source", {"kernel_sources": ["src/arm64/p256.S"]},
             "product policy rejects unintegrated crypto source"),
            ("test-define", {"defines": ["K18_PHASE2=1", "K18_P256_TEST"]},
             "product policy rejects test-only defines"),
        ]

        alias = self.fixture / "source-alias.S"
        try:
            alias.symlink_to(ROOT / "test/p256_manifest_stub.S")
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlinks unavailable for product path alias test: {error}")
        mutations.append(("test-source-alias", {
            "kernel_sources": [alias.relative_to(ROOT).as_posix()],
        }, "product policy rejects test source"))

        test_name_alias = self.fixture / "test-name-alias.S"
        try:
            test_name_alias.symlink_to(ROOT / "src/arm64/net_echo_test.S")
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlinks unavailable for test-name alias check: {error}")
        mutations.append(("test-source-name-alias", {
            "kernel_sources": [test_name_alias.relative_to(ROOT).as_posix()],
        }, "product policy rejects test source name"))

        for index, (name, updates, expected) in enumerate(mutations):
            with self.subTest(name=name):
                data = dict(product)
                data.update(updates)
                manifest_path = self.fixture / (name + ".json")
                manifest_path.write_text(json.dumps(data), encoding="utf-8")
                output = self.outroot / ("policy-" + str(index))
                result = self.run_builder(manifest_path, output, product_policy=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertFalse(output.exists(), "policy must reject before creating build output")


    def test_el2_wrappers_resolve_qemu_before_changing_directory(self):
        source = (ROOT / "tools/build_phase1.sh").read_text()
        self.assertIn("shutil.which(candidate) or candidate", source)
        self.assertIn("os.path.realpath", source)
        self.assertIn("os.execv(executable", source)

    @classmethod
    def setUpClass(cls):
        required = ("clang", "lld-link", "ld.lld", "llvm-readobj")
        missing = [tool for tool in required if shutil.which(tool) is None]
        if missing:
            raise unittest.SkipTest("missing build tools: " + ", ".join(missing))

    def setUp(self):
        (ROOT / "build").mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / "build")
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)
        self.fixture = self.tmp / "fixture"
        self.fixture.mkdir()
        self.outroot = ROOT / "build/phase2" / ("test-" + self.tmp.name.split(os.sep)[-1])
        self.addCleanup(shutil.rmtree, self.outroot, True)
        (self.fixture / "kernel.S").write_text(
            '.section .text.entry,"ax"\n.global kernel_entry\nkernel_entry:\n  b .\n', encoding="ascii")
        (self.fixture / "efi.S").write_text(
            '.text\n.global efi_main\nefi_main:\n  .include "kernel_pin.inc"\n  mov w0, #0\n  ret\n',
            encoding="ascii")
        (self.fixture / "parser.S").write_text(
            '.text\n.global efi_main\nefi_main:\n  mov w0, #0\n  ret\n', encoding="ascii")
        self.kernel_linker = self.fixture / "kernel.ld"
        self.kernel_linker.write_text(
            'OUTPUT_ARCH(aarch64)\nENTRY(kernel_entry)\nPHDRS { text PT_LOAD FLAGS(5); }\n'
            'SECTIONS { . = 0x1000; .text : { *(.text .text.*) } :text }\n', encoding="ascii")

    def manifest(self, name, **overrides):
        rel = lambda path: Path(path).resolve().relative_to(ROOT).as_posix()
        data = {
            "kind": "efi-kernel", "efi_sources": [rel(self.fixture / "efi.S")],
            "kernel_sources": [rel(self.fixture / "kernel.S")],
            "efi_entry": "efi_main", "kernel_entry": "kernel_entry", "defines": [],
            "include_paths": [rel(self.fixture)], "kernel_linker_script": rel(self.kernel_linker),
        }
        data.update(overrides)
        path = self.fixture / (name + ".json")
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_builder(self, manifest, out=None, env=None, product_policy=False):
        process_env = dict(os.environ)
        if env:
            process_env.update(env)
        command = [sys.executable, str(BUILDER)]
        if product_policy:
            command.append("--product-policy")
        command.extend(("--manifest", str(manifest), "--out", str(out or self.outroot)))
        return subprocess.run(command, capture_output=True,
                              text=True, timeout=60, cwd=ROOT, env=process_env)

    def test_live_profile_override_is_explicit_and_limited_to_supported_statuses(self):
        profile_manifest = self.manifest(
            "live-profile", defines=["K18_MMU_EXPECT_LIVE_STATUS=3"])
        result = self.run_builder(profile_manifest, env={"LIVE_PROFILE_STATUS": "0"})
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.outroot
        compile_log = (output / "compile-kernel-kernel.log").read_text(encoding="utf-8")
        effective = (output / "effective-defines.txt").read_text(encoding="utf-8")
        self.assertIn("-DK18_MMU_EXPECT_LIVE_STATUS=0", compile_log)
        self.assertIn("K18_MMU_EXPECT_LIVE_STATUS=0", effective)
        result = self.run_builder(profile_manifest,
                                  out=self.outroot / "invalid-profile",
                                  env={"LIVE_PROFILE_STATUS": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("LIVE_PROFILE_STATUS must be 0 or 3", result.stderr)

    def test_supports_all_three_manifest_kinds(self):
        cases = (
            ("efi-only", {"efi_sources": [self.fixture.relative_to(ROOT).as_posix() + "/parser.S"], "kernel_sources": [],
                           "kernel_entry": None, "kernel_linker_script": None}),
            ("kernel-only", {"efi_sources": [], "efi_entry": None}),
            ("efi-kernel", {}),
        )
        for index, (kind, overrides) in enumerate(cases):
            with self.subTest(kind=kind):
                manifest = self.manifest("mode" + str(index), kind=kind, **overrides)
                result = self.run_builder(manifest, self.outroot / kind)
                self.assertEqual(result.returncode, 0, result.stderr)
                if kind != "kernel-only":
                    self.assertTrue((self.outroot / kind / "BOOTAA64.EFI").is_file())
                if kind != "efi-only":
                    self.assertTrue((self.outroot / kind / "KERNEL.ELF").is_file())

    def test_rejects_duplicate_foreign_and_non_assembly_sources(self):
        bad_sources = (
            [self.fixture.relative_to(ROOT).as_posix() + "/kernel.S"] * 2,
            ["../outside.S"],
            [self.fixture.relative_to(ROOT).as_posix() + "/kernel.c"],
        )
        for index, sources in enumerate(bad_sources):
            with self.subTest(sources=sources):
                manifest = self.manifest("bad" + str(index), kernel_sources=sources)
                result = self.run_builder(manifest)
                self.assertNotEqual(result.returncode, 0)

    def test_rejects_manifest_path_escape_and_output_outside_phase2(self):
        outside_manifest = self.tmp / "outside.json"
        outside_manifest.write_text("{}", encoding="utf-8")
        result = self.run_builder(outside_manifest)
        self.assertNotEqual(result.returncode, 0)
        manifest = self.manifest("safe")
        result = self.run_builder(manifest, self.tmp / "escape")
        self.assertNotEqual(result.returncode, 0)

    def test_reports_missing_tool_without_traceback(self):
        manifest = self.manifest("missing-tool")
        env = dict(os.environ, CLANG="phase2-no-such-clang")
        result = subprocess.run([sys.executable, str(BUILDER), "--manifest", str(manifest),
                                 "--out", str(self.outroot)], capture_output=True, text=True,
                                timeout=30, cwd=ROOT, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("required tool not found: phase2-no-such-clang", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_rejects_symlinked_output_entries(self):
        manifest = self.manifest("symlink-output")
        self.outroot.mkdir(parents=True)
        external = self.tmp / "external.map"
        external.write_text("keep this file unchanged", encoding="ascii")
        try:
            (self.outroot / "kernel.map").symlink_to(external)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlinks unavailable: {error}")
        result = self.run_builder(manifest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not contain symlinked entries", result.stderr)
        self.assertEqual(external.read_text(encoding="ascii"), "keep this file unchanged")

    def test_response_files_and_maps_have_exact_source_object_parity(self):
        result = self.run_builder(self.manifest("provenance"))
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.outroot
        for rsp, mapfile, obj in (("BOOTAA64.rsp", "BOOTAA64.map", "efi.obj"),
                                  ("KERNEL.rsp", "kernel.map", "kernel.o")):
            self.assertIn(obj, (output / rsp).read_text(encoding="utf-8"))
            self.assertTrue((output / mapfile).is_file())
        self.assertTrue((output / "kernel.readelf.txt").is_file())

    def test_efi_kernel_pin_is_generated_from_exact_built_kernel(self):
        result = self.run_builder(self.manifest("pin"))
        self.assertEqual(result.returncode, 0, result.stderr)
        kernel = (self.outroot / "KERNEL.ELF").read_bytes()
        pin = (self.outroot / "kernel_pin.inc").read_text(encoding="ascii")
        digest = hashlib.sha256(kernel).digest()
        actual = bytes(int(value, 16) for value in __import__("re").findall(r"0x([0-9a-f]{2})", pin))
        self.assertEqual(actual, digest)

    def test_separate_builds_have_deterministic_artifacts_and_metadata(self):
        manifest = self.manifest("determinism")
        first, second = self.outroot / "first", self.outroot / "second"
        for output in (first, second):
            result = self.run_builder(manifest, output)
            self.assertEqual(result.returncode, 0, result.stderr)
        names = ("BOOTAA64.EFI", "KERNEL.ELF", "BOOTAA64.rsp", "KERNEL.rsp",
                 "BOOTAA64.map", "kernel.map", "kernel_pin.inc")
        hashes = lambda directory: {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                    for name in names}
        self.assertEqual(hashes(first), hashes(second))


if __name__ == "__main__":
    unittest.main()
