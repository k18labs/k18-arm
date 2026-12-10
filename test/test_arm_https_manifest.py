# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Tests for the fixed local HTTPS product manifest and embedded site source."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tools import arm_https_manifest, build_arm_https_product, build_phase2_variant


class HttpsManifestTests(unittest.TestCase):
    @staticmethod
    def normalize_sources(manifest):
        normalized = dict(manifest)
        for key in ("efi_sources", "kernel_sources", "include_paths"):
            normalized[key] = [(arm_https_manifest.ROOT / item).resolve() for item in manifest[key]]
        return normalized

    def test_generated_blob_source_uses_only_fixed_local_paths(self):
        with tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            local_out = Path(directory) / "https-local"
            site = local_out / "site"
            site.mkdir(parents=True)
            (site / "site.bin").write_bytes(b"local-site")
            (site / "site.inc").write_text(".equ SITE_LEN, 10\n", encoding="ascii")
            with mock.patch.object(arm_https_manifest, "OUT", local_out):
                generated = arm_https_manifest.write_site_blob_source()
            text = generated.read_text(encoding="ascii")
            self.assertEqual(generated, local_out / "site_blob.S")
            self.assertIn("SPDX-License-Identifier: Apache-2.0", text)
            self.assertIn('#include "site/site.inc"', text)
            self.assertIn("k18_https_site_blob:", text)
            self.assertIn('.incbin "site/site.bin"', text)
            self.assertNotIn(str(Path(directory)), text)
            clang = shutil.which("clang")
            if clang:
                result = subprocess.run(
                    [clang, "--target=aarch64-unknown-none-elf", "-fintegrated-as",
                     "-I", str(local_out), "-I", str(site), "-c", str(generated),
                     "-o", str(local_out / "site_blob.o")],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_product_manifest_is_fixed_and_excludes_test_adapters(self):
        data = arm_https_manifest.manifest_spec(require_inputs=False)
        self.assertIn("K18_HTTPS_PRODUCT=1", data["defines"])
        self.assertIn("K18_SMP_STARTUP=1", data["defines"])
        self.assertIn("K18_SMP_RNG_STARTUP=1", data["defines"])
        self.assertIn("src/arm64/net_https_app.S", data["kernel_sources"])
        self.assertIn("src/arm64/net_http.S", data["kernel_sources"])
        self.assertIn("build/phase2/https-local/site_blob.S", data["kernel_sources"])
        self.assertIn("src/arm64/p256.S", data["kernel_sources"])
        self.assertIn("src/arm64/ecdsa_der.S", data["kernel_sources"])
        self.assertNotIn("src/arm64/net_tls_test.S", data["kernel_sources"])
        self.assertNotIn("K18_TLS_TCP_TEST=1", data["defines"])

    def test_product_manifest_includes_concurrent_ipv4_https_worker_path(self):
        data = arm_https_manifest.manifest_spec(require_inputs=False)
        required_sources = {
            "src/arm64/net_client.S",
            "src/arm64/net_service_worker.S",
            "src/arm64/net_https_worker.S",
            "src/arm64/net_smp_bridge.S",
            "src/arm64/net_smp_egress.S",
            "src/arm64/net_smp_route.S",
            "src/arm64/smp_queue.S",
            "src/arm64/smp_dispatch.S",
            "src/arm64/smp_worker.S",
            "src/arm64/smp_worker_sched.S",
            "src/arm64/net_smp_product.S",
        }
        self.assertTrue(required_sources.issubset(data["kernel_sources"]))
        self.assertIn("K18_SMP_PRODUCT_CANDIDATE=1", data["defines"])
        self.assertIn("K18_SMP_PRODUCT_ROUTE_CANDIDATE=1", data["defines"])
        self.assertIn("K18_SMP_CLIENT_TIMER_POLL=1", data["defines"])

    def test_product_route_sources_exclude_qmp_debug_instrumentation(self):
        data = arm_https_manifest.manifest_spec(require_inputs=False)
        source_names = {
            "src/arm64/net_smp_product.S",
            "src/arm64/net_service.S",
            "src/arm64/net_runtime.S",
            "src/arm64/net_https_worker.S",
            "src/arm64/smp_worker.S",
        }
        self.assertTrue(source_names.issubset(data["kernel_sources"]))
        for relative in source_names:
            source = (arm_https_manifest.ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("k18_" + "net_smp_product_diag_", source, relative)
            self.assertNotIn("k18_" + "net_runtime_diag_tx_busy", source, relative)
            self.assertNotIn("k18_" + "smp_worker_diag", source, relative)
            self.assertNotIn("k18_" + "net_https_worker_diag", source, relative)

    def test_dual_stack_default_excludes_ipv6_only_when_explicitly_requested(self):
        default = arm_https_manifest.manifest_spec(require_inputs=False)
        sources = {f"src/arm64/{name}.S" for name in
                   ("net_icmp6", "net_tcp_frame6", "net_ipv6_control")}
        self.assertTrue(sources.issubset(default["kernel_sources"]))
        self.assertIn("K18_IPV6_SERVICE=1", default["defines"])
        fallback = arm_https_manifest.manifest_spec(require_inputs=False, ipv6=False)
        self.assertEqual(set(default["kernel_sources"]) - set(fallback["kernel_sources"]), sources)
        self.assertNotIn("K18_IPV6_SERVICE=1", fallback["defines"])
        self.assertEqual(arm_https_manifest.manifest_spec(require_inputs=False), default)

    def test_manifest_writer_refuses_alternate_location(self):
        with tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            alternate = Path(directory) / "untrusted.json"
            with self.assertRaisesRegex(build_arm_https_product.ProductBuildError, "ignored build/phase2 path"):
                build_arm_https_product.write_manifest(alternate)

    def test_generated_paths_reject_symlinked_parents(self):
        original = Path.is_symlink
        with mock.patch.object(Path, "is_symlink", autospec=True,
                               side_effect=lambda path: str(path).endswith("https-local") or original(path)):
            with self.assertRaisesRegex(arm_https_manifest.HttpsManifestError, "must not be symlinks"):
                arm_https_manifest._require_no_symlink_components(arm_https_manifest.OUT / "identity.inc")

    def test_only_exact_legacy_blob_source_is_migrated(self):
        with tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            output = Path(directory) / "https-local"
            site = output / "site"
            site.mkdir(parents=True)
            legacy = site / "site_blob.S"
            legacy.write_text(arm_https_manifest.LEGACY_SITE_BLOB_SOURCE, encoding="ascii")
            arm_https_manifest.migrate_stale_site_blob_source(output)
            self.assertFalse(legacy.exists())
            legacy.write_text("keep this user file\n", encoding="ascii")
            with self.assertRaisesRegex(arm_https_manifest.HttpsManifestError, "unrecognized file"):
                arm_https_manifest.migrate_stale_site_blob_source(output)
            self.assertEqual(legacy.read_text(encoding="ascii"), "keep this user file\n")

    def test_product_site_limit_reserves_kernel_loader_headroom(self):
        arm_https_manifest.validate_product_site_size(arm_https_manifest.MAX_PRODUCT_SITE_BYTES)
        with self.assertRaisesRegex(arm_https_manifest.HttpsManifestError, "loader caps.*32 MiB"):
            arm_https_manifest.validate_product_site_size(arm_https_manifest.MAX_PRODUCT_SITE_BYTES + 1)
        with self.assertRaises(arm_https_manifest.HttpsManifestError):
            arm_https_manifest.validate_product_site_size(0)

    def test_manifest_writer_uses_only_canonical_fields(self):
        expected = arm_https_manifest.manifest_spec(require_inputs=False)
        with mock.patch.object(build_arm_https_product, "product_manifest", return_value=expected), \
             tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            path = Path(directory) / "https-product.json"
            with mock.patch.object(build_arm_https_product, "MANIFEST", path):
                with mock.patch.object(arm_https_manifest, "MANIFEST", path):
                    result = build_arm_https_product.write_manifest(path)
            self.assertEqual(json.loads(result.read_text(encoding="utf-8")), expected)
            self.assertNotIn("private", result.read_text(encoding="utf-8").lower())

    def test_product_policy_allows_signer_only_for_exact_https_manifest(self):
        expected = arm_https_manifest.manifest_spec(require_inputs=False)
        normalized = self.normalize_sources(expected)
        with tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            manifest = Path(directory) / "https-product.json"
            manifest.write_text(json.dumps(expected), encoding="utf-8")
            with mock.patch.object(build_phase2_variant, "HTTPS_PRODUCT_MANIFEST", manifest), \
                 mock.patch.object(arm_https_manifest, "manifest_spec", return_value=expected):
                build_phase2_variant.enforce_product_policy(normalized, manifest)
                altered = dict(expected)
                altered["kernel_sources"] = [*expected["kernel_sources"], "src/arm64/net_echo_test.S"]
                manifest.write_text(json.dumps(altered), encoding="utf-8")
                with self.assertRaisesRegex(build_phase2_variant.BuildError, "fixed local product source set"):
                    build_phase2_variant.enforce_product_policy(normalized, manifest)
            unsupported = arm_https_manifest.manifest_spec(False, ipv6=False)
            other = Path(directory) / "other.json"
            other.write_text(json.dumps(unsupported), encoding="utf-8")
            with self.assertRaisesRegex(build_phase2_variant.BuildError, "unintegrated crypto"):
                build_phase2_variant.enforce_product_policy(self.normalize_sources(unsupported), other)

    def test_product_policy_selects_default_and_explicit_ipv4_only_canonical_manifests(self):
        enabled = arm_https_manifest.manifest_spec(require_inputs=False)
        manifest_spec = arm_https_manifest.manifest_spec
        fallback = manifest_spec(require_inputs=False, ipv6=False)
        normalized = self.normalize_sources(enabled)
        normalized_fallback = self.normalize_sources(fallback)
        with tempfile.TemporaryDirectory(dir=arm_https_manifest.ROOT / "build" / "phase2") as directory:
            manifest = Path(directory) / "https-product.json"
            manifest.write_text(json.dumps(enabled), encoding="utf-8")
            with mock.patch.object(build_phase2_variant, "HTTPS_PRODUCT_MANIFEST", manifest), \
                 mock.patch.object(arm_https_manifest, "manifest_spec",
                                   side_effect=lambda *, ipv6: manifest_spec(False, ipv6=ipv6)):
                build_phase2_variant.enforce_product_policy(normalized, manifest)
                manifest.write_text(json.dumps(fallback), encoding="utf-8")
                with self.assertRaisesRegex(build_phase2_variant.BuildError, "fixed local product source set"):
                    build_phase2_variant.enforce_product_policy(normalized_fallback, manifest)
                build_phase2_variant.enforce_product_policy(
                    normalized_fallback, manifest, https_ipv6=False)
            manifest.write_text(json.dumps(enabled), encoding="utf-8")
            with self.assertRaisesRegex(build_phase2_variant.BuildError, "canonical HTTPS product"):
                build_phase2_variant.enforce_product_policy(normalized, manifest)

    def test_https_cli_defaults_to_dual_stack_and_accepts_ipv4_only(self):
        args = ["--site", "site", "--chain", "chain", "--key", "key",
                "--ca-file", "ca", "--hostname", "localhost"]
        with mock.patch.object(build_arm_https_product, "build", return_value=Path("fixture")) as build, \
             mock.patch("builtins.print"):
            self.assertEqual(build_arm_https_product.main(args), 0)
            self.assertTrue(build.call_args.kwargs["ipv6"])
            self.assertEqual(build_arm_https_product.main([*args, "--ipv4-only"]), 0)
            self.assertFalse(build.call_args.kwargs["ipv6"])


if __name__ == "__main__":
    unittest.main()
