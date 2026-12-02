import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import kernel_pack


class KernelPackTests(unittest.TestCase):
    def test_round_trip_and_deterministic_output(self):
        source = (b"AArch64 kernel segment with repeated data\0" * 1024)
        first = kernel_pack.pack(source)
        second = kernel_pack.pack(source)
        self.assertEqual(first, second)
        self.assertLess(len(first), len(source))
        self.assertEqual(kernel_pack.unpack(first), source)

    def test_dynamic_huffman_stream_is_used_when_profitable(self):
        # A varied, repetitive corpus makes zlib select a dynamic block rather
        # than a fixed Huffman block. The EFI-side C decoder consumes this same
        # artifact in the normal packer integration test.
        source = (b"kernel: AArch64 UEFI virtio TLS HTTP payload\n" * 4096)
        packed = kernel_pack.pack(source)
        self.assertEqual((packed[kernel_pack.HEADER.size] >> 1) & 0x3, 2)
        self.assertEqual(kernel_pack.unpack(packed), source)

    def test_random_data_round_trip(self):
        source = bytes((i * 73 + 19) & 0xFF for i in range(4096))
        self.assertEqual(kernel_pack.unpack(kernel_pack.pack(source)), source)

    def test_rejects_bad_magic_version_and_checksum(self):
        valid = bytearray(kernel_pack.pack(b"kernel" * 100))
        for offset, value in ((0, ord("X")), (4, 2), (12, valid[12] ^ 1)):
            changed = bytearray(valid)
            changed[offset] = value
            with self.subTest(offset=offset), self.assertRaises(kernel_pack.PackError):
                kernel_pack.unpack(bytes(changed))

    def test_rejects_truncation_and_trailing_bytes(self):
        valid = kernel_pack.pack(b"kernel" * 100)
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(valid[:-1])
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(valid + b"trailing")

    def test_rejects_wrong_declared_size_and_limit(self):
        valid = bytearray(kernel_pack.pack(b"kernel" * 100))
        struct.pack_into("<I", valid, 8, 1)
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(bytes(valid))
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(kernel_pack.pack(b"kernel" * 100), max_output=10)
        over_limit = kernel_pack.HEADER.pack(
            kernel_pack.MAGIC, kernel_pack.VERSION, kernel_pack.MAX_KERNEL_SIZE + 1, 0
        ) + b"\x03\x00"
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(over_limit)

    def test_rejects_corrupt_deflate(self):
        valid = bytearray(kernel_pack.pack(b"kernel" * 100))
        valid[-1] ^= 0xFF
        with self.assertRaises(kernel_pack.PackError):
            kernel_pack.unpack(bytes(valid))

    def test_actual_kernel_size(self):
        # Optional integration check when the normal build artifact exists.
        kernel = Path("build/KERNEL-CRYPTO-HW.ELF")
        if not kernel.exists():
            self.skipTest("crypto smoke kernel has not been built")
        packed = kernel_pack.pack(kernel.read_bytes())
        self.assertEqual(kernel_pack.unpack(packed), kernel.read_bytes())
        self.assertLess(len(packed) + 23, 18000)


if __name__ == "__main__":
    unittest.main()
