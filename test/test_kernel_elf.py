from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from tools.check_kernel_elf import ElfError, check_kernel_elf


ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
RX_LOAD = (1, 5, 0x1000, 0x4000, 0x4000, 4, 4, 0x1000)
RW_LOAD = (1, 6, 0x2000, 0x6000, 0x6000, 4, 0x1800, 0x1000)
DYNAMIC_HEADER = (2, 6, 0x1010, 0x4010, 0x4010, 32, 32, 8)
DYNAMIC_LOAD = (1, 5, 0x1000, 0x4000, 0x4000, 48, 48, 0x1000)


def elf_fixture(*segments, entry=0x4000, phoff=64, phentsize=56, phnum=None,
                dynamic_tags=()):
    data = bytearray(0x2004)
    ELF_HEADER.pack_into(
        data, 0, b"\x7fELF\x02\x01\x01", 3, 183, 1, entry, phoff, 0, 0, 64,
        phentsize, len(segments) if phnum is None else phnum, 0, 0, 0,
    )
    for index, segment in enumerate(segments):
        PROGRAM_HEADER.pack_into(data, 64 + index * 56, *segment)
    for index, tag in enumerate(dynamic_tags):
        struct.pack_into("<qQ", data, 0x1010 + index * 16, *tag)
    return data


def with_fields(segment, **fields):
    names = ("type", "flags", "offset", "vaddr", "paddr", "filesz", "memsz", "align")
    return tuple(fields.get(name, value) for name, value in zip(names, segment))


class KernelElfTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "KERNEL.ELF"

    def check(self, data, **limits):
        self.path.write_bytes(data)
        return check_kernel_elf(self.path, **limits)

    def assert_rejected(self, code, data, **limits):
        with self.assertRaises(ElfError) as raised:
            self.check(data, **limits)
        self.assertEqual(raised.exception.code, code)

    def test_valid_minimal_et_dyn(self):
        layout = self.check(elf_fixture(RX_LOAD))
        self.assertEqual(
            (layout.load_min_vaddr, layout.load_span, layout.entry_offset,
             layout.phoff, layout.phnum),
            (0x4000, 0x1000, 0, 64, 1),
        )

    def test_discontiguous_segments_include_holes_and_rounded_bss_in_span(self):
        text = with_fields(RX_LOAD, filesz=8, memsz=8)
        layout = self.check(elf_fixture(RW_LOAD, text, entry=0x4004))
        self.assertEqual(
            (layout.load_min_vaddr, layout.load_span, layout.entry_offset),
            (0x4000, 0x4000, 4),
        )

    def test_rejects_wrong_elf_identification_and_header_fields(self):
        for offset, value, expected in (
            (0, 0, "elf_magic"),
            (4, 1, "elf_class"),
            (5, 2, "elf_endian"),
            (6, 2, "elf_version"),
            (16, 2, "elf_type"),
            (18, 62, "elf_machine"),
            (20, 2, "elf_version"),
            (52, 63, "elf_header_size"),
        ):
            with self.subTest(expected=expected, offset=offset):
                data = elf_fixture(RX_LOAD)
                data[offset] = value
                self.assert_rejected(expected, data)

    def test_rejects_truncated_header_or_program_table(self):
        valid = elf_fixture(RX_LOAD)
        self.assert_rejected("elf_header_size", valid[:63])
        self.assert_rejected("ph_bounds", valid[:119])

    def test_rejects_invalid_program_header_entry_size_and_count(self):
        self.assert_rejected("ph_entry_size", elf_fixture(RX_LOAD, phentsize=55))
        for count in (0, 33, 0xffff):
            with self.subTest(count=count):
                self.assert_rejected("ph_count", elf_fixture(RX_LOAD, phnum=count))

    def test_rejects_program_header_table_overflow(self):
        self.assert_rejected("ph_bounds", elf_fixture(RX_LOAD, phoff=2**64 - 32))

    def test_accepts_32_program_headers_without_loading_inert_metadata(self):
        note = (4, 4, 0x0800, 0, 0, 0, 0, 4)
        stack = (0x6474e551, 6, 0, 0, 0, 0, 0, 0)
        layout = self.check(elf_fixture(RX_LOAD, stack, *([note] * 30)))
        self.assertEqual(layout.phnum, 32)
        self.assertEqual(layout.load_span, 0x1000)

    def test_rejects_segment_file_memory_and_rounding_overflow(self):
        for fields, expected in (
            ({"offset": 2**64 - 4096, "filesz": 4096, "memsz": 4096}, "load_file_bounds"),
            ({"vaddr": 2**64 - 4096, "memsz": 4096}, "load_memory_bounds"),
            ({"vaddr": 2**64 - 4096, "memsz": 4}, "load_memory_bounds"),
        ):
            with self.subTest(fields=fields):
                self.assert_rejected(expected, elf_fixture(with_fields(RX_LOAD, **fields)))

    def test_rejects_out_of_bounds_file_data(self):
        self.assert_rejected(
            "load_file_bounds", elf_fixture(with_fields(RX_LOAD, offset=0x3000)),
        )
        self.assert_rejected(
            "load_sizes", elf_fixture(with_fields(RX_LOAD, filesz=5)),
        )

    def test_rejects_bad_entry_or_missing_executable_load(self):
        for entry in (0x3ffc, 0x4004, 0x5000, 0x6000):
            with self.subTest(entry=entry):
                self.assert_rejected("entry", elf_fixture(RX_LOAD, RW_LOAD, entry=entry))
        self.assert_rejected("entry", elf_fixture(RW_LOAD, entry=0x6000))
        self.assert_rejected(
            "entry", elf_fixture(with_fields(RX_LOAD, memsz=0x1000), entry=0x4004),
        )

    def test_rejects_misaligned_entry_inside_executable_data(self):
        for entry in (0x4001, 0x4002, 0x4003):
            with self.subTest(entry=entry):
                self.assert_rejected("entry", elf_fixture(RX_LOAD, entry=entry))

    def test_rejects_writable_executable_load(self):
        self.assert_rejected(
            "load_wx", elf_fixture(with_fields(RX_LOAD, flags=7)),
        )

    def test_rejects_overlapping_load_pages(self):
        long_rx = with_fields(RX_LOAD, memsz=0x1001)
        adjacent_rw = with_fields(RW_LOAD, vaddr=0x5000)
        for segments in ((long_rx, adjacent_rw), (adjacent_rw, long_rx)):
            with self.subTest(segments=segments):
                self.assert_rejected("load_overlap", elf_fixture(*segments))

    def test_rejects_invalid_load_alignment(self):
        for fields in ({"vaddr": 0x4001}, {"offset": 0x1001}, {"align": 0},
                       {"align": 3}, {"align": 8192}):
            with self.subTest(fields=fields):
                self.assert_rejected(
                    "load_alignment", elf_fixture(with_fields(RX_LOAD, **fields)),
                )

    def test_rejects_forbidden_program_headers(self):
        for kind in (3, 5, 7, 0x70000000):
            with self.subTest(kind=kind):
                self.assert_rejected(
                    "forbidden_ph", elf_fixture(RX_LOAD, (kind, 0, 0, 0, 0, 0, 0, 0)),
                )
        self.assert_rejected(
            "forbidden_ph", elf_fixture(RX_LOAD, (0x6474e551, 7, 0, 0, 0, 0, 0, 0)),
        )

    def test_accepts_dynamic_tags_with_empty_relocation_table(self):
        self.check(elf_fixture(DYNAMIC_LOAD, DYNAMIC_HEADER, dynamic_tags=((8, 0),)))

    def test_rejects_nonempty_dynamic_relocation_table(self):
        for tag in (2, 7, 8, 9, 17, 18, 19, 20, 23, 35, 36, 37, 0x6ffffff9, 0x6ffffffa):
            with self.subTest(tag=tag):
                self.assert_rejected(
                    "dynamic_relocations",
                    elf_fixture(DYNAMIC_LOAD, DYNAMIC_HEADER, dynamic_tags=((tag, 24),)),
                )

    def test_rejects_text_relocation_indicators(self):
        for tag in ((22, 0), (30, 4)):
            with self.subTest(tag=tag):
                self.assert_rejected(
                    "dynamic_relocations",
                    elf_fixture(DYNAMIC_LOAD, DYNAMIC_HEADER, dynamic_tags=(tag,)),
                )

    def test_rejects_unsupported_dynamic_tags(self):
        for tag in (1, 12, 0x60000010):
            with self.subTest(tag=tag):
                self.assert_rejected(
                    "dynamic_tag",
                    elf_fixture(DYNAMIC_LOAD, DYNAMIC_HEADER, dynamic_tags=((tag, 24),)),
                )

    def test_rejects_malformed_dynamic_table(self):
        for segment in (
            with_fields(DYNAMIC_HEADER, offset=0x3000),
            with_fields(DYNAMIC_HEADER, filesz=17),
            with_fields(DYNAMIC_HEADER, memsz=16),
        ):
            with self.subTest(segment=segment):
                self.assert_rejected("dynamic_bounds", elf_fixture(DYNAMIC_LOAD, segment))
        self.assert_rejected(
            "dynamic_bounds",
            elf_fixture(DYNAMIC_LOAD, DYNAMIC_HEADER, dynamic_tags=((6, 0), (11, 24))),
        )

    def test_rejects_oversized_file_and_accepts_exact_limit(self):
        data = elf_fixture(RX_LOAD)
        self.assert_rejected("file_size", data, max_file_bytes=len(data) - 1)
        self.check(data, max_file_bytes=len(data))
        self.assert_rejected("file_size", b"")

    def test_rejects_invalid_limit_before_opening_path(self):
        for limit in (-2, 0, False, True, 1.5, "16", None, sys.maxsize):
            with self.subTest(limit=limit):
                with self.assertRaises(ElfError) as raised:
                    check_kernel_elf(self.path, max_file_bytes=limit)
                self.assertEqual(raised.exception.code, "file_limit")

    def test_rejects_oversized_span_and_accepts_exact_limit(self):
        data = elf_fixture(RX_LOAD, RW_LOAD)
        self.assert_rejected("image_span", data, max_span_bytes=0x3fff)
        self.check(data, max_span_bytes=0x4000)
        huge_load = with_fields(RX_LOAD, memsz=32 * 1024 * 1024 + 1)
        self.assert_rejected("image_span", elf_fixture(huge_load))

    def test_cli_reports_layout_or_named_error(self):
        script = Path(__file__).resolve().parents[1] / "tools/check_kernel_elf.py"
        self.path.write_bytes(elf_fixture(RX_LOAD))
        command = [sys.executable, script, self.path]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0x4000", result.stdout)
        self.path.write_bytes(b"invalid")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("elf_header_size", result.stderr)
