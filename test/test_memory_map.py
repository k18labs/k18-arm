from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qemu_memory_smoke as memory


def descriptor(kind, start, pages, stride=40):
    row = bytearray(stride)
    struct.pack_into("<I", row, 0, kind)
    struct.pack_into("<Q", row, 8, start)
    struct.pack_into("<Q", row, 24, pages)
    return bytes(row)


class MemoryMapTests(unittest.TestCase):
    def test_unordered_descriptors_produce_sorted_conventional_extents(self):
        blob = descriptor(7, 0x40000000, 8) + descriptor(11, 0x09000000, 1)
        self.assertEqual(memory.usable_extents(blob, 40, []), [(0x40000000, 0x40008000)])

    def test_adjacent_conventional_rows_are_coalesced(self):
        blob = descriptor(7, 0x40001000, 2) + descriptor(7, 0x40000000, 1)
        self.assertEqual(memory.usable_extents(blob, 40, []), [(0x40000000, 0x40003000)])

    def test_rejects_invalid_stride_version_and_bytes(self):
        row = descriptor(7, 0x40000000, 1)
        for blob, stride, version in ((row, 39, 1), (row, 40, 2), (row + b"x", 40, 1)):
            with self.subTest(stride=stride, version=version, size=len(blob)):
                with self.assertRaises(ValueError):
                    memory.usable_extents(blob, stride, [], version)

    def test_rejects_zero_pages_shift_overflow_and_end_overflow(self):
        for row in (descriptor(7, 0x40000000, 0),
                    descriptor(7, 0x40000000, (1 << 62)),
                    descriptor(7, 0xFFFFFFFFFFFFF000, 2)):
            with self.subTest(row=row[:32]):
                with self.assertRaises(ValueError):
                    memory.usable_extents(row, 40, [])

    def test_rejects_overlapping_descriptors_even_when_unordered(self):
        blob = descriptor(7, 0x40001000, 4) + descriptor(7, 0x40000000, 2)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            memory.usable_extents(blob, 40, [])

    def test_only_conventional_memory_is_allocatable(self):
        blob = b"".join(descriptor(kind, 0x40000000 + i * 0x1000, 1)
                        for i, kind in enumerate((1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12)))
        self.assertEqual(memory.usable_extents(blob, 40, []), [])

    def test_reservations_and_retained_objects_split_ranges_exactly(self):
        blob = descriptor(7, 0x40000000, 16)
        cuts = [(0x40002000, 0x40004000), (0x4000A000, 0x4000B000)]
        self.assertEqual(memory.usable_extents(blob, 40, cuts),
                         [(0x40000000, 0x40002000), (0x40004000, 0x4000A000),
                          (0x4000B000, 0x40010000)])

    def test_unaligned_exclusions_round_outward_and_remove_empty_extents(self):
        ranges = [(0x40000000, 0x40002000)]
        self.assertEqual(memory.subtract(ranges, (0x40001001, 0x40001FFF)),
                         [(0x40000000, 0x40001000)])
        self.assertEqual(memory.subtract(ranges, (0x40000001, 0x40000FFF)),
                         [(0x40001000, 0x40002000)])
        self.assertEqual(memory.subtract(ranges, (0x40000001, 0x40001FFF)), [])

    def test_exhaustion_of_extent_table_is_rejected(self):
        ranges = [(i * 0x2000, i * 0x2000 + 0x1000) for i in range(511)]
        ranges.append((0x10000000, 0x10003000))
        with self.assertRaisesRegex(ValueError, "capacity"):
            memory.subtract(ranges, (0x10001000, 0x10002000))

    def test_allocation_checks_zero_alignment_cap_and_exhaustion(self):
        extents = [(0x40001000, 0x40010000)]
        base, after = memory.allocate(extents, 2, 4, 0x40008000)
        self.assertEqual(base, 0x40004000)
        self.assertEqual(after, [(0x40006000, 0x40010000)])
        for pages, align, cap in ((0, 1, 0), (1, 0, 0), (2, 3, 0), (100, 1, 0), (1, 1, 0x40001FFF)):
            with self.subTest(pages=pages, align=align, cap=cap):
                self.assertEqual(memory.allocate(extents, pages, align, cap)[0], 0)

    def test_page_zero_is_skipped_and_allocations_move_only_forward(self):
        ranges = [(0, 0x1000), (0x41000000, 0x41002000),
                  (0x41004000, 0x41010000)]
        self.assertEqual(memory.allocate(ranges, 1, 1)[0], 0x41000000)
        after_first = memory.allocate([(0x41000000, 0x41002000),
                                       (0x41004000, 0x41010000)], 4, 4)[1]
        self.assertEqual(after_first, [(0x41008000, 0x41010000)])
        base2, after_second = memory.allocate(after_first, 1, 1, 0x41009000)
        self.assertEqual(base2, 0x41008000)
        base3, after_third = memory.allocate(after_second, 7, 1)
        self.assertEqual(base3, 0x41009000)
        self.assertEqual(after_third, [])
        self.assertEqual(memory.allocate(after_third, 1, 1)[0], 0)

    def test_retained_object_collision_removes_conventional_page(self):
        blob = descriptor(7, 0x40000000, 2)
        extents = memory.usable_extents(blob, 40, [(0x40000001, 0x40000FFF)])
        self.assertEqual(extents, [(0x40001000, 0x40002000)])


if __name__ == "__main__":
    unittest.main()
