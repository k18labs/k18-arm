# SPDX-License-Identifier: Apache-2.0
"""Bounded QEMU coverage for caller-owned HTTPS client state APIs."""

import os
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from test_tls13_connection import fixture
from tools.arm_site_pack import pack_site

ROOT = Path(__file__).resolve().parents[1]
MODULES = """tls13_connection tls13_stream tls13_parse tls13_transcript tls13_server tls13_schedule net_http
tls13_hkdf_label tls13_application_keys tls13_flight tls13_finished tls13_record
tls13_record_aead hmac_hkdf sha256 aes_gcm x25519 p256 ecdsa_der""".split()


def host_path(path):
    if os.name != "nt":
        return str(path)
    return subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(path)], text=True).strip()


def invoke(args, cwd=ROOT, timeout=20):
    if os.name == "nt":
        args = ["wsl", "--cd", host_path(cwd), "-e", "sh", "-c", shlex.join(args)]
        cwd = None
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(f"command timed out after {timeout}s") from exc
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout + result.stderr


class HttpsClientApiTests(unittest.TestCase):
    def test_fragmented_client_hello_two_states_and_output_backpressure(self):
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            site_root = directory / "site"
            site_root.mkdir()
            site_bytes = b"hello from K18 ARM\n"
            (site_root / "index.html").write_bytes(site_bytes)
            packed = directory / "packed-site"
            pack_site(site_root, packed)
            metadata = json.loads((packed / "site.json").read_text(encoding="utf-8"))
            response = metadata["paths"]["/index.html"]["head"].encode("latin-1") + site_bytes
            request = b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"
            fixture(directory, api_http_request=request, api_http_response=response)
            (directory / "identity.inc").write_bytes((directory / "conn_identity.inc").read_bytes())
            site_constants = (packed / "site.inc").read_text(encoding="ascii")
            site_blob = (packed / "site.bin").read_bytes()
            site_asm = [site_constants, '\n.section .rodata,"a"\n.balign 16\n.global k18_https_site_blob\nk18_https_site_blob:\n']
            for start in range(0, len(site_blob), 32):
                site_asm.append(".byte " + ",".join(map(str, site_blob[start:start + 32])) + "\n")
            (directory / "site.inc").write_text("".join(site_asm), encoding="ascii")
            image = host_path(directory / "https-client-api.elf")
            build = [*shlex.split(os.environ.get("CLANG", "clang")), "--target=aarch64-none-elf",
                     "-fuse-ld=lld", "-nostdlib", "-Wl,--build-id=none",
                     "-Wl,--wrap=k18_p256_sign_hash",
                     "-Wl,-T," + host_path(ROOT / "test/net_service_model.ld"),
                     "-I" + host_path(ROOT / "src/arm64"), "-I", host_path(directory),
                     *(host_path(ROOT / f"src/arm64/{module}.S") for module in MODULES),
                     host_path(ROOT / "test/net_https_client_api_model.S"), "-o", image]
            invoke(build, timeout=45)
            output = invoke([os.environ.get("QEMU", "qemu-system-aarch64"), "-machine", "virt",
                             "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                             "-semihosting-config", "enable=on,target=native",
                             "-device", f"loader,file={image},cpu-num=0"], timeout=20)
            self.assertIn("HTTPS_CLIENT_API_PASS", output)


if __name__ == "__main__":
    unittest.main()
