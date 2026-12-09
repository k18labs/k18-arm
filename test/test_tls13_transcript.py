#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the assembly transcript against RFC 8448 and host SHA-256."""

import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]

# The handshake messages and handshake traffic transcript hash from RFC 8448 §3.
CLIENT = bytes.fromhex("""
01 00 00 c0 03 03 cb 34 ec b1 e7 81 63 ba 1c 38 c6 da cb 19 6a 6d ff a2
1a 8d 99 12 ec 18 a2 ef 62 83 02 4d ec e7 00 00 06 13 01 13 03 13 02 01
00 00 91 00 00 00 0b 00 09 00 00 06 73 65 72 76 65 72 ff 01 00 01 00 00
0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00
23 00 00 00 33 00 26 00 24 00 1d 00 20 99 38 1d e5 60 e4 bd 43 d2 3d 8e
43 5a 7d ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a af 2c 00 2b 00
03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03 02 03 08 04 08 05 08 06
04 01 05 01 06 01 02 01 04 02 05 02 06 02 02 02 00 2d 00 02 01 01 00 1c
00 02 40 01
""")
SERVER = bytes.fromhex("""
02 00 00 56 03 03 a6 af 06 a4 12 18 60 dc 5e 6e 60 24 9c d3 4c 95 93 0c
8a c5 cb 14 34 da c1 55 77 2e d3 e2 69 28 00 13 01 00 00 2e 00 33 00 24
00 1d 00 20 c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6 72 e1 56 d6 cc 25
3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f 00 2b 00 02 03 04
""")
TRAFFIC_HASH = bytes.fromhex(
    "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"
)
# An HRR selecting P-256 from CLIENT's supported groups and TLS 1.3.
RETRY = bytes.fromhex(
    "020000340303cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c00130100000c003300020017002b00020304"
)


class Tls13TranscriptTests(unittest.TestCase):
    def test_qemu_transcript(self):
        self.assertEqual(hashlib.sha256(CLIENT + SERVER).digest(), TRAFFIC_HASH)
        self.assertEqual(int.from_bytes(RETRY[1:4], "big"), len(RETRY) - 4)
        synthetic = bytes.fromhex("fe000020") + hashlib.sha256(CLIENT).digest()
        fixtures = {
            "client": CLIENT, "server": SERVER, "retry": RETRY,
            "synthetic": synthetic, "traffic_hash": TRAFFIC_HASH,
            "empty_hash": hashlib.sha256(b"").digest(),
            "retry_hash": hashlib.sha256(synthetic + RETRY).digest(),
            "full_hash": hashlib.sha256(bytes.fromhex("0b00fffc") + bytes(65532)).digest(),
        }
        with tempfile.TemporaryDirectory() as temporary:
            temp_dir = Path(temporary)
            (temp_dir / "transcript_vectors.inc").write_text("".join(
                f"{name}:\n.byte " + ",".join(map(str, data)) + "\n"
                f".equ {name}_size, .-{name}\n"
                for name, data in fixtures.items()
            ), encoding="ascii")
            runner = ["wsl", "-e"] if os.name == "nt" else []
            directory = str(temp_dir)
            if runner:
                directory = subprocess.check_output(
                    [*runner, "wslpath", "-a", directory], text=True
                ).strip()
            image = f"{directory}/transcript.elf"
            build = [
                *shlex.split(os.environ.get("CLANG", "clang")),
                "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
                "-Wl,--build-id=none", "-Wl,-T,test/tls13_hkdf_model.ld",
                "-Wl,--wrap=arm_sha256_digest", "-Isrc/arm64", f"-I{directory}",
                "src/arm64/sha256.S", "src/arm64/tls13_transcript.S",
                "test/tls13_transcript_model.S", "-o", image,
            ]
            run = [
                os.environ.get("QEMU", "qemu-system-aarch64"),
                "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M",
                "-nographic", "-semihosting-config", "enable=on,target=native",
                "-device", f"loader,file={image},cpu-num=0",
            ]
            for command in (build, run):
                result = subprocess.run([*runner, *command], cwd=ROOT, capture_output=True,
                                        text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("TLS13_TRANSCRIPT_MODEL_PASS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
