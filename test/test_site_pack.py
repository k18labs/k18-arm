import gzip
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import site_pack


def unpack(data):
    fields = struct.unpack_from("<4sHH12I", data)
    _, _, _, total, slots, routes, responses, hash_off, resp_off, path_off, blob_off, p80, nf, method, bad = fields
    assert total == len(data)
    recs = []
    for i in range(responses):
        off, length, head, flags = struct.unpack_from("<IIII", data, resp_off + i * 16)
        recs.append((data[off:off+length], head, flags))
    paths = {}
    for slot in range(slots):
        hashed, off = struct.unpack_from("<II", data, hash_off + slot * 8)
        if not off:
            continue
        n, plain, zipped, plain304, zipped304 = struct.unpack_from("<HHHHH", data, off)
        key = data[off+10:off+10+n]
        paths[key] = (plain, zipped, plain304, zipped304)
        assert site_pack.fnv1a(key) == hashed
    return recs, paths, (p80, nf, method, bad), blob_off


class SitePackerTests(unittest.TestCase):
    def make_site(self, root):
        (root / "index.html").write_text("home page", encoding="utf-8")
        (root / "404.html").write_text("gone", encoding="utf-8")
        (root / "assets").mkdir()
        (root / "assets" / "index.html").write_text("assets home", encoding="utf-8")
        (root / "assets" / "large.txt").write_bytes((b"static text " * 200) + b"end")
        (root / "assets" / "logo.png").write_bytes(b"\x89PNG\r\n")

    def test_deterministic_routes_gzip_etag_and_p80(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self.make_site(root)
            one = site_pack.build_site(root)
            two = site_pack.build_site(root)
            self.assertEqual(one, two)
            records, paths, specials, blob = unpack(one)
            self.assertIn(b"/", paths)
            self.assertIn(b"/assets/", paths)
            self.assertIn(b"/assets", paths)
            self.assertIn(b"/assets/large.txt", paths)
            plain, zipped, p304, z304 = paths[b"/assets/large.txt"]
            self.assertNotEqual(zipped, site_pack.NO_RESPONSE)
            raw, head, _ = records[zipped]
            self.assertIn(b"Content-Encoding: gzip\r\n", raw[:head])
            self.assertIn(b"Vary: Accept-Encoding\r\n", records[plain][0][:records[plain][1]])
            self.assertEqual(gzip.decompress(raw[head:]), (b"static text " * 200) + b"end")
            self.assertIn(b"ETag: \"", records[plain][0][:records[plain][1]])
            self.assertTrue(records[p304][0].startswith(b"HTTP/1.1 304"))
            self.assertTrue(records[z304][0].startswith(b"HTTP/1.1 304"))
            self.assertGreaterEqual(blob, 56)
            self.assertIn(b"home page", records[specials[0]][0])
            self.assertIn(b"gone", records[specials[1]][0])

    def test_redirect_mode_and_input_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); self.make_site(root)
            data = site_pack.build_site(root, p80="redirect", name="example.test")
            recs, _, specials, _ = unpack(data)
            self.assertIn(b"Location: https://example.test/", recs[specials[0]][0])
            for host in ("-bad.test", "bad..test", "x\r\nInjected: yes", "[bad]"):
                with self.assertRaises(site_pack.SiteError):
                    site_pack.build_site(root, p80="redirect", name=host)
            with self.assertRaises(site_pack.SiteError):
                site_pack.build_site(root, extra_headers=("Content-Length: 1",))
            with self.assertRaises(site_pack.SiteError):
                site_pack.build_site(root, extra_headers=("X-Test: ok\r\nX-Evil: yes",))

    def test_symlink_rejected_and_empty_site_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "site"; root.mkdir()
            empty = site_pack.build_site(root)
            self.assertTrue(unpack(empty)[1] == {})
            external = Path(tmp) / "external"; external.write_text("secret")
            try:
                (root / "link").symlink_to(external)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            with self.assertRaises(site_pack.SiteError):
                site_pack.build_site(root)

    def test_already_compressed_file_has_no_duplicate_gzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); root.mkdir(exist_ok=True)
            (root / "x.png").write_bytes(b"x" * 2048)
            _, routes, _, _ = unpack(site_pack.build_site(root))
            self.assertEqual(routes[b"/x.png"][1], site_pack.NO_RESPONSE)


if __name__ == "__main__":
    unittest.main()
