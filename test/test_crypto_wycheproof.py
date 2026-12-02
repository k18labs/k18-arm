import ctypes
import json
import os
from pathlib import Path
import unittest


ROOT = Path(__file__).parents[1]
LIBRARY = os.environ.get("K18_CRYPTO_LIB")


@unittest.skipUnless(LIBRARY, "set K18_CRYPTO_LIB through the Makefile host-vector target")
class WycheproofAesGcmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = ctypes.CDLL(LIBRARY)
        u8p = ctypes.POINTER(ctypes.c_uint8)
        cls.lib.arm_aes128_gcm_seal.argtypes = [
            u8p, u8p, u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
        ]
        cls.lib.arm_aes128_gcm_seal.restype = ctypes.c_bool
        cls.lib.arm_aes128_gcm_open.argtypes = [
            u8p, u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p,
        ]
        cls.lib.arm_aes128_gcm_open.restype = ctypes.c_bool
        cls.lib.arm_x25519.argtypes = [u8p, u8p, u8p]
        cls.lib.arm_x25519.restype = ctypes.c_bool

    @staticmethod
    def buffer(data, minimum=1):
        result = (ctypes.c_uint8 * max(len(data), minimum))()
        if data:
            ctypes.memmove(result, data, len(data))
        return result

    def test_aes128_gcm_wycheproof_vectors(self):
        vectors = ROOT / "test" / "vectors" / "wycheproof-aes128-gcm-96-128.json"
        document = json.loads(vectors.read_text(encoding="utf-8"))
        checked = 0
        for group in document["testGroups"]:
            self.assertEqual((group["keySize"], group["ivSize"], group["tagSize"]), (128, 96, 128))
            for case in group["tests"]:
                key, nonce, aad, message, ciphertext, tag = (
                    bytes.fromhex(case[name]) for name in ("key", "iv", "aad", "msg", "ct", "tag")
                )
                self.assertEqual((len(key), len(nonce), len(tag)), (16, 12, 16), case["tcId"])
                output = self.buffer(bytes(len(ciphertext)))
                opened = self.buffer(bytes(len(ciphertext)))
                key_buf, nonce_buf = self.buffer(key), self.buffer(nonce)
                aad_buf = self.buffer(aad)
                message_buf = self.buffer(message)
                ciphertext_buf = self.buffer(ciphertext)
                tag_buf = self.buffer(tag)

                if case["result"] == "valid":
                    self.assertTrue(self.lib.arm_aes128_gcm_seal(
                        output, tag_buf, key_buf, nonce_buf, aad_buf, len(aad),
                        message_buf, len(message),
                    ), case["tcId"])
                    self.assertEqual(bytes(output)[:len(ciphertext)], ciphertext, case["tcId"])
                    self.assertEqual(bytes(tag_buf), tag, case["tcId"])
                    self.assertTrue(self.lib.arm_aes128_gcm_open(
                        opened, key_buf, nonce_buf, aad_buf, len(aad), ciphertext_buf,
                        len(ciphertext), tag_buf,
                    ), case["tcId"])
                    self.assertEqual(bytes(opened)[:len(message)], message, case["tcId"])
                elif case["result"] == "invalid":
                    ctypes.memset(opened, 0xA5, len(opened))
                    self.assertFalse(self.lib.arm_aes128_gcm_open(
                        opened, key_buf, nonce_buf, aad_buf, len(aad), ciphertext_buf,
                        len(ciphertext), tag_buf,
                    ), case["tcId"])
                    self.assertEqual(bytes(opened)[:len(ciphertext)], bytes(len(ciphertext)), case["tcId"])
                else:
                    self.fail(f"unsupported Wycheproof result {case['result']!r} in tcId {case['tcId']}")
                checked += 1
        self.assertEqual(checked, document["numberOfTests"])

    def test_x25519_wycheproof_vectors(self):
        vectors = ROOT / "test" / "vectors" / "wycheproof-x25519.json"
        document = json.loads(vectors.read_text(encoding="utf-8"))
        checked = 0
        for group in document["testGroups"]:
            self.assertEqual(group["curve"], "curve25519")
            for case in group["tests"]:
                private = self.buffer(bytes.fromhex(case["private"]))
                public = self.buffer(bytes.fromhex(case["public"]))
                expected = bytes.fromhex(case["shared"])
                output = self.buffer(bytes([0xA5]) * 32)
                ok = self.lib.arm_x25519(output, private, public)
                if any(expected):
                    self.assertTrue(ok, case["tcId"])
                    self.assertEqual(bytes(output), expected, case["tcId"])
                else:
                    self.assertFalse(ok, case["tcId"])
                    self.assertEqual(bytes(output), bytes(32), case["tcId"])
                checked += 1
        self.assertEqual(checked, document["numberOfTests"])


if __name__ == "__main__":
    unittest.main()
