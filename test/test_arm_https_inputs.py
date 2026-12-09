# SPDX-License-Identifier: Apache-2.0
"""Tests for local-only K18 ARM HTTPS input preparation."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from tools import arm_https_manifest, build_arm_https_inputs as build


class HttpsInputValidationTests(unittest.TestCase):
    def setUp(self):
        temp_root = build.REPO_ROOT / "build" / "tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=temp_root)
        self.root = Path(self.temp.name)
        self.chain = self.root / "chain.pem"
        self.key = self.root / "key.pem"
        self.ca = self.root / "ca.pem"
        self.chain.write_bytes(b"leaf and intermediate bundle")
        self.key.write_bytes(b"private key")
        self.ca.write_bytes(b"trusted roots")

    def tearDown(self):
        self.temp.cleanup()

    @mock.patch.object(build.subprocess, "run")
    @mock.patch.object(build.embed_tls_identity, "_pem_certificates", return_value=(b"leaf", b"intermediate"))
    def test_openssl_checks_chain_server_purpose_and_hostname(self, parse_chain, run):
        def success(command, **kwargs):
            if command[1] == "x509":
                return SimpleNamespace(returncode=0, stdout=(
                    "        X509v3 Subject Alternative Name:\n            DNS:site.example\n"
                    "        X509v3 Extended Key Usage:\n            TLS Web Server Authentication\n"
                    "        X509v3 Key Usage:\n            Digital Signature\n"), stderr="")
            return SimpleNamespace(returncode=0, stdout="leaf.pem: OK\n", stderr="")
        run.side_effect = success
        with mock.patch.object(build.shutil, "which", return_value=r"C:\tools\openssl.exe"):
            build.validate_identity_with_openssl(self.chain, self.key, self.ca, "site.example", r"C:\tools\openssl.exe")
        command = run.call_args_list[-1].args[0]
        self.assertIn("-purpose", command)
        self.assertIn("sslserver", command)
        self.assertIn("-verify_hostname", command)
        self.assertIn("site.example", command)
        self.assertIn("-CAfile", command)
        self.assertIn("-untrusted", command)
        self.assertEqual(run.call_args_list[-1].kwargs["timeout"], 30)

    def test_rejects_url_or_wildcard_hostname_before_running_openssl(self):
        with mock.patch.object(build.subprocess, "run") as run:
            with self.assertRaisesRegex(build.BuildInputsError, "plain DNS name"):
                build.validate_identity_with_openssl(self.chain, self.key, self.ca, "https://site.example")
            run.assert_not_called()

    @mock.patch.object(build.subprocess, "run")
    @mock.patch.object(build.embed_tls_identity, "_pem_certificates", return_value=(b"leaf",))
    def test_rejects_openssl_validation_failure(self, parse_chain, run):
        run.side_effect = [
            SimpleNamespace(returncode=0, stdout=(
                "        X509v3 Subject Alternative Name:\n            DNS:site.example\n"
                "        X509v3 Extended Key Usage:\n            TLS Web Server Authentication\n"
                "        X509v3 Key Usage:\n            Digital Signature\n"), stderr=""),
            SimpleNamespace(returncode=1, stderr="CN mismatch\n", stdout=""),
        ]
        with mock.patch.object(build.shutil, "which", return_value=r"C:\tools\openssl.exe"):
            with self.assertRaisesRegex(build.BuildInputsError, "OpenSSL rejected"):
                build.validate_identity_with_openssl(self.chain, self.key, self.ca, "site.example", r"C:\tools\openssl.exe")

    def test_output_must_be_under_ignored_build_area(self):
        with self.assertRaisesRegex(build.BuildInputsError, "below ignored build"):
            build._safe_out(self.root / "outside")

    def test_output_rejects_symlinked_intermediate_directory(self):
        target = build.REPO_ROOT / "build" / "phase2" / "nested-link" / "out"
        is_link = Path.is_symlink
        with mock.patch.object(Path, "is_symlink", autospec=True,
                               side_effect=lambda path: str(path).endswith("nested-link") or is_link(path)):
            with self.assertRaisesRegex(build.BuildInputsError, "components must not be symlinks"):
                build._safe_out(target)

    def test_prepare_reruns_after_migrating_only_the_old_owned_blob_source(self):
        repo_build = build.REPO_ROOT / "build" / "phase2"
        with tempfile.TemporaryDirectory(dir=repo_build) as directory:
            local = Path(directory) / "https-local"
            site_input = Path(directory) / "source-site"
            site_input.mkdir()
            (site_input / "index.html").write_text("ok\n", encoding="utf-8")
            old_site_dir = local / "site"
            old_site_dir.mkdir(parents=True)
            legacy = old_site_dir / "site_blob.S"
            legacy.write_text(arm_https_manifest.LEGACY_SITE_BLOB_SOURCE, encoding="ascii")
            with mock.patch.object(build, "validate_identity_with_openssl"), \
                 mock.patch.object(build.embed_tls_identity, "build_include", return_value=b".ascii \\\"test\\\"\\n"), \
                 mock.patch.object(arm_https_manifest, "OUT", local):
                build.prepare(site_input, self.chain, self.key, self.ca, "site.example", local)
                self.assertFalse(legacy.exists())
                generated = arm_https_manifest.write_site_blob_source()
                self.assertEqual(generated, local / "site_blob.S")
                build.prepare(site_input, self.chain, self.key, self.ca, "site.example", local)
                self.assertTrue(generated.is_file())
                self.assertFalse(legacy.exists())

    def test_extension_reader_only_uses_the_named_extension_block(self):
        certificate = (
            "        X509v3 Subject Alternative Name:\n            DNS:site.example\n"
            "        X509v3 Extended Key Usage:\n            TLS Web Server Authentication\n"
            "        X509v3 Key Usage:\n            Digital Signature\n")
        self.assertEqual(build._extension_text(certificate, "X509v3 Subject Alternative Name"), "DNS:site.example")
        self.assertNotIn("DNS:", build._extension_text(certificate, "X509v3 Key Usage"))


if __name__ == "__main__":
    unittest.main()
