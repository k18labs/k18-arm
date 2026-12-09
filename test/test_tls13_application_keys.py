#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the AArch64 application key schedule with RFC 8448 and Python."""

import hashlib
import hmac
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]

# RFC 8448 section 3, Simple 1-RTT Handshake. Result fields are client/server
# application traffic secrets followed by each direction's AES key and IV.
HANDSHAKE = bytes.fromhex(
    "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
)
SERVER_FINISHED_HASH = bytes.fromhex(
    "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13"
)
MASTER = bytes.fromhex(
    "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
)
APPLICATION_KEYS = bytes.fromhex(
    "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"
    "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"
    "17422dda596ed5d9acd890e3c63f5051" "5b78923dee08579033e523d9"
    "9f02283b6c9c07efc26bb9f2ac92e356" "cf782b88dd83549aadf1e984"
)


def expand(secret, label, context=b"", length=32):
    label = b"tls13 " + label
    info = (length.to_bytes(2, "big") + bytes([len(label)]) + label
            + bytes([len(context)]) + context)
    # All outputs fit in the first SHA-256 HKDF expansion block.
    return hmac.digest(secret, info + b"\x01", "sha256")[:length]


def application_keys(secret, digest):
    salt = expand(secret, b"derived", hashlib.sha256(b"").digest())
    master = hmac.digest(salt, bytes(32), "sha256")
    client = expand(master, b"c ap traffic", digest)
    server = expand(master, b"s ap traffic", digest)
    keys = b"".join(expand(traffic, label, length=size)
                    for traffic in (client, server)
                    for label, size in ((b"key", 16), (b"iv", 12)))
    return master, client + server + keys


class Tls13ApplicationKeysTests(unittest.TestCase):
    def test_application_keys_and_failure_boundaries(self):
        self.assertEqual(application_keys(HANDSHAKE, SERVER_FINISHED_HASH),
                         (MASTER, APPLICATION_KEYS))
        extra_cases = [
            (bytes(range(32)), SERVER_FINISHED_HASH),
            (HANDSHAKE, bytes(range(32))),
            (bytes(32), bytes(32)),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            rows = [HANDSHAKE + SERVER_FINISHED_HASH + MASTER + APPLICATION_KEYS]
            for secret, digest in extra_cases:
                master, expected = application_keys(secret, digest)
                rows.append(secret + digest + master + expected)
            (Path(temporary) / "app_vectors.bin").write_bytes(b"".join(rows))

            runner = ["wsl", "-e"] if os.name == "nt" else []
            directory = temporary
            if runner:
                directory = subprocess.check_output(
                    [*runner, "wslpath", "-a", directory], text=True
                ).strip()
            image = directory + "/app_keys.elf"
            build = [
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                "-Wl,--wrap=k18_hkdf_sha256_extract",
                "-Wl,--wrap=k18_tls13_hkdf_expand_label",
                "-Isrc/arm64", "-Wa,-I," + directory,
                "src/arm64/sha256.S", "src/arm64/hmac_hkdf.S",
                "src/arm64/tls13_hkdf_label.S",
                "src/arm64/tls13_application_keys.S",
                "test/tls13_application_keys_model.S", "-o", image,
            ]
            run = [
                os.environ.get("QEMU", "qemu-system-aarch64"),
                "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]
            for command in (build, run):
                result = subprocess.run(
                    [*runner, *command], cwd=ROOT, capture_output=True,
                    text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_APPLICATION_KEYS_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
