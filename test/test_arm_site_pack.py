# SPDX-License-Identifier: Apache-2.0
"""Tests for deterministic, bounded ARM static-site image packing."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools import arm_site_pack

ROOT = Path(__file__).resolve().parents[1]
PACKER = ROOT / "tools" / "arm_site_pack.py"


def pack(site: Path, out: Path, **environment):
    env = os.environ.copy()
    env.update({"COMPRESS": "0", **environment})
    return subprocess.run(
        [sys.executable, str(PACKER), str(site), str(out)],
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def constants(path: Path):
    source = path.read_text(encoding="ascii")
    return {name: int(value) for name, value in re.findall(
        r"^(?:\.equ\s+)?(\w+)[,\s]+(\d+)\s*$", source, re.M
    )}


def response_for(blob: bytes, conf: dict[str, int], wanted_path: bytes):
    slots = conf["PT_MASK"] + 1
    for slot in range(slots):
        hashed, record_at = __import__("struct").unpack_from("<II", blob, slot * 8)
        if not record_at:
            continue
        response_id, path_len = __import__("struct").unpack_from("<HH", blob, record_at)
        path = blob[record_at + 4:record_at + 4 + path_len]
        if path == wanted_path:
            at = conf["AT_OFF"] + response_id * 16
            response_at, size, head_size, flags = __import__("struct").unpack_from("<IIII", blob, at)
            return blob[response_at:response_at + size], head_size, flags, hashed
    raise AssertionError(f"path not packed: {wanted_path!r}")


class ArmSitePackTests(unittest.TestCase):
    def test_rejects_file_over_remaining_input_budget_before_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site"
            site.mkdir()
            large = site / "large.bin"
            with large.open("wb") as stream:
                stream.truncate(129)

            with mock.patch.object(arm_site_pack, "MAX_SITE", 128), \
                    mock.patch.object(arm_site_pack.os, "fdopen",
                                      side_effect=AssertionError("oversized body was read")):
                with self.assertRaisesRegex(arm_site_pack.PackError, "remaining site input limit"):
                    arm_site_pack._pack(site, {"COMPRESS": "0"})

    def test_path_table_slot_limit_matches_http_abi(self):
        self.assertEqual(arm_site_pack._slot_count((1 << 19)), 1 << 20)
        with self.assertRaisesRegex(arm_site_pack.PackError, "1,048,576"):
            arm_site_pack._slot_count((1 << 19) + 1)
        arm_site_pack._validate_url_path(b"/" + b"a" * 4095)
        with self.assertRaisesRegex(arm_site_pack.PackError, "4096"):
            arm_site_pack._validate_url_path(b"/" + b"a" * 4096)

    def test_packs_expected_lookup_response_and_metadata_deterministically(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site"
            site.mkdir()
            (site / "index.html").write_bytes(b"<h1>home</h1>\n")
            (site / "a b.txt").write_bytes(b"alpha\x00beta\n")
            first, second = root / "first", root / "second"

            result = pack(site, first, CACHE="0", HSTS="31536000")

            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ("site.bin", "site.inc", "page80.bin", "site.json"):
                self.assertTrue((first / name).is_file(), name)
            conf = constants(first / "site.inc")
            self.assertIn("RESPONSE_COUNT", conf)
            self.assertIn(".equ SITE_LEN,", (first / "site.inc").read_text())
            self.assertLessEqual(conf["PT_MASK"] + 1, 1 << 20)
            source = root / "constants.S"
            obj = root / "constants.o"
            source.write_text((first / "site.inc").read_text(encoding="ascii"), encoding="ascii")
            assembled = subprocess.run(
                [os.environ.get("CLANG", "clang"), "--target=aarch64-none-elf", "-c", "-x", "assembler",
                 str(source), "-o", str(obj)], capture_output=True, text=True, check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            blob = (first / "site.bin").read_bytes()
            response, head_len, flags, hashed = response_for(blob, conf, b"/a%20b.txt")
            head, body = response[:head_len], response[head_len:]
            self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"))
            self.assertIn(b"Content-Type: text/plain; charset=utf-8\r\n", head)
            self.assertIn(b"Content-Length: 11\r\n", head)
            self.assertEqual(body, b"alpha\x00beta\n")
            self.assertNotEqual(hashed, 0)
            self.assertEqual(flags & 1, 0)
            metadata = json.loads((first / "site.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["paths"]["/a%20b.txt"]["length"], 11)
            self.assertEqual(metadata["files"], 2)

            again = pack(site, second, CACHE="0", HSTS="31536000")
            self.assertEqual(again.returncode, 0, again.stderr)
            for name in ("site.bin", "site.inc", "page80.bin", "site.json"):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_rejects_symlinked_site_files_and_does_not_write_partial_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            site = root / "site"
            site.mkdir()
            try:
                (site / "link.txt").symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            out = root / "out"

            result = pack(site, out)

            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((out / "site.bin").exists())

    def test_rejects_symlinked_site_root_and_output_nested_under_site(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            actual = root / "actual"
            actual.mkdir()
            (actual / "index.html").write_text("ok", encoding="utf-8")
            linked = root / "linked"
            try:
                linked.symlink_to(actual, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            rejected_root = pack(linked, root / "root-output")
            self.assertNotEqual(rejected_root.returncode, 0)

            nested_output = pack(actual, actual / "packed")
            self.assertNotEqual(nested_output.returncode, 0)
            self.assertFalse((actual / "packed" / "site.bin").exists())

    def test_compresses_large_text_and_writes_etag_forms(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site"
            site.mkdir()
            (site / "large.txt").write_bytes((b"repeatable content\n" * 300))
            out = root / "out"

            result = pack(site, out, COMPRESS="1")

            self.assertEqual(result.returncode, 0, result.stderr)
            metadata = json.loads((out / "site.json").read_text(encoding="utf-8"))
            forms = metadata["paths"]["/large.txt"]["forms"]
            self.assertIn("gzip", forms)
            self.assertIn('ETag: "', forms["gzip"]["head"])
            self.assertTrue(forms["gzip"]["not_modified"].startswith("HTTP/1.1 304 Not Modified"))

    def test_rejects_header_injection_without_replacing_existing_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site"
            site.mkdir()
            (site / "index.html").write_text("ok", encoding="utf-8")
            out = root / "out"
            out.mkdir()
            (out / "site.bin").write_bytes(b"previous")

            result = pack(site, out, HEADERS="X-Test: ok\r\nX-Evil: yes")

            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((out / "site.bin").read_bytes(), b"previous")

    def test_rejects_custom_etag_without_replacing_existing_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site"
            site.mkdir()
            (site / "index.html").write_text("ok", encoding="utf-8")
            out = root / "out"
            out.mkdir()
            (out / "site.bin").write_bytes(b"previous")
            (out / "site.json").write_text("previous metadata", encoding="utf-8")

            result = pack(site, out, HEADERS='ETag: "attacker"')

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("managed HTTP header", result.stderr)
            self.assertEqual((out / "site.bin").read_bytes(), b"previous")
            self.assertEqual((out / "site.json").read_text(encoding="utf-8"),
                             "previous metadata")

    def test_rejects_non_directory_site_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plain = root / "file"
            plain.write_text("not a directory", encoding="utf-8")
            bad = pack(plain, root / "bad")
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
