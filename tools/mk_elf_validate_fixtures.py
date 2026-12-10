#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the standalone assembly validator's fixture table and read-only bytes."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "test")]
from tools.check_kernel_elf import ElfError, ElfLayout, check_kernel_elf
from test_kernel_elf import DYNAMIC_HEADER, DYNAMIC_LOAD, RW_LOAD, RX_LOAD, elf_fixture, with_fields


@dataclass(frozen=True)
class Case:
    name: str
    data: bytes | bytearray
    layout: ElfLayout | None = None


def fixtures():
    minimal = elf_fixture(RX_LOAD)
    single = ElfLayout(0x4000, 0x1000, 0, 64, 1)
    pair = ElfLayout(0x4000, 0x1000, 0, 64, 2)
    text = with_fields(RX_LOAD, filesz=8, memsz=8)
    yield Case("minimal", minimal, single)
    yield Case("discontiguous", elf_fixture(RW_LOAD, text, entry=0x4004),
               ElfLayout(0x4000, 0x4000, 4, 64, 2))
    yield Case("entry_in_second_load", elf_fixture(with_fields(RW_LOAD, vaddr=0), RX_LOAD),
               ElfLayout(0, 0x5000, 0x4000, 64, 2))
    high = (1 << 64) - 8192
    yield Case("unsigned_vaddr", elf_fixture(with_fields(RX_LOAD, vaddr=high, memsz=4096),
                                              entry=high), ElfLayout(high, 4096, 0, 64, 1))
    # No alignment requirement on e_phoff or on PT_DYNAMIC's byte offset.
    odd_table = elf_fixture(RX_LOAD, phoff=65)
    odd_table[65:121] = odd_table[64:120]
    yield Case("odd_phoff", odd_table, ElfLayout(0x4000, 0x1000, 0, 65, 1))
    for align in (1, 2, 1024):
        load = with_fields(RX_LOAD, offset=4096 + align, align=align)
        yield Case(f"align_{align}", elf_fixture(load), single)
    yield Case("empty_load_same_page", elf_fixture(RX_LOAD, with_fields(RX_LOAD, filesz=0,
                                                                        memsz=0)), pair)
    yield Case("entry_last_file_byte", elf_fixture(with_fields(RX_LOAD, filesz=1)), single)
    size = 16 * 1024**2
    yield Case("file_at_limit", minimal.ljust(size, b"\0"), single)
    yield Case("file_over_limit", minimal.ljust(size + 1, b"\0"))
    size = 32 * 1024**2
    yield Case("span_at_limit", elf_fixture(with_fields(RX_LOAD, memsz=size)),
               ElfLayout(0x4000, size, 0, 64, 1))
    yield Case("span_over_limit", elf_fixture(with_fields(RX_LOAD, memsz=size + 1)))
    yield Case("empty_file", b"")
    yield Case("short_header", minimal[:63])
    yield Case("short_table", minimal[:119])
    for offset, value in ((0, 0), (4, 1), (5, 2), (6, 2), (16, 2), (18, 62),
                          (20, 2), (52, 63)):
        data = minimal.copy()
        data[offset] = value
        yield Case(f"bad_header_at_{offset}", data)
    yield Case("phentsize", elf_fixture(RX_LOAD, phentsize=55))
    for count in (0, 33, 65535):
        yield Case(f"bad_count_{count}", elf_fixture(RX_LOAD, phnum=count))
    yield Case("phoff_inside_header", elf_fixture(RX_LOAD, phoff=63))
    yield Case("phoff_wrap", elf_fixture(RX_LOAD, phoff=2**64 - 32))
    for name, fields in (
        ("file_wrap", dict(offset=2**64 - 4096, filesz=4096, memsz=4096)),
        ("file_past_end", dict(offset=0x3000)), ("file_gt_memory", dict(filesz=5)),
        ("memory_wrap", dict(vaddr=2**64 - 4096, memsz=4096)),
        ("rounding_wrap", dict(vaddr=2**64 - 4096, memsz=4)),
        ("wx", dict(flags=7)), ("unaligned_vaddr", dict(vaddr=0x4001)),
        ("incongruent", dict(offset=0x1001)), ("zero_align", dict(align=0)),
        ("non_power_two", dict(align=3)), ("large_align", dict(align=8192)),
    ):
        # Always include a second executable load so an invalid entry cannot mask a bad load.
        other = with_fields(RX_LOAD, vaddr=0x8000)
        yield Case(name, elf_fixture(other, with_fields(RX_LOAD, **fields), entry=0x8000))
    wide = with_fields(RX_LOAD, memsz=0x1001)
    adjacent = with_fields(RW_LOAD, vaddr=0x5000)
    yield Case("adjacent_pages", elf_fixture(RX_LOAD, adjacent), ElfLayout(0x4000, 0x3000, 0, 64, 2))
    yield Case("overlap", elf_fixture(wide, adjacent))
    yield Case("overlap_reversed", elf_fixture(adjacent, wide))
    for entry in (0x3ffc, 0x4001, 0x4002, 0x4003, 0x4004, 0x5000, 0x6000):
        yield Case(f"bad_entry_{entry:x}", elf_fixture(RX_LOAD, RW_LOAD, entry=entry))
    yield Case("entry_in_bss", elf_fixture(with_fields(RX_LOAD, memsz=4096), entry=0x4004))
    yield Case("no_exec", elf_fixture(RW_LOAD, entry=0x6000))
    yield Case("no_load", elf_fixture((0,) * 8))

    def metadata(kind, flags=0):
        return (kind, flags, 0, 0, 0, 0, 0, 0)

    inert = [metadata(kind) for kind in (0, 4, 6, 0x6474e550, 0x6474e552, 0x6474e553)]
    yield Case("phnum_32", elf_fixture(*inert, metadata(0x6474e551, 6), *([metadata(4)] * 24),
                                       RX_LOAD), ElfLayout(0x4000, 4096, 0, 64, 32))
    loads = [with_fields(RX_LOAD, vaddr=page * 4096) for page in reversed(range(32))]
    yield Case("all_32_loads", elf_fixture(*loads), ElfLayout(0, 32 * 4096, 0x4000, 64, 32))
    for kind in (3, 5, 7, 0x70000000):
        yield Case(f"forbidden_ph_{kind:x}", elf_fixture(RX_LOAD, metadata(kind)))
    yield Case("executable_stack", elf_fixture(RX_LOAD, metadata(0x6474e551, 7)))

    def dynamic(*tags, segment=DYNAMIC_HEADER):
        return elf_fixture(DYNAMIC_LOAD, segment, dynamic_tags=tags)

    for tag in (2, 7, 8, 9, 17, 18, 19, 20, 23, 35, 36, 37, 0x6ffffff9, 0x6ffffffa):
        yield Case(f"empty_reloc_{tag:x}", dynamic((tag, 0)), pair)
        yield Case(f"nonempty_reloc_{tag:x}", dynamic((tag, 24)))
    for tag in (4, 5, 6, 10, 11, 21, 30, 0x6ffffef5, 0x6ffffffb):
        yield Case(f"inert_tag_{tag:x}", dynamic((tag, 1)), pair)
    for tag, value in ((1, 0), (12, 24), (22, 0), (30, 4), (0x60000010, 24),
                       (-1, 0), ((1 << 32) + 6, 0)):
        yield Case(f"bad_tag_{tag}", dynamic((tag, value)))
    yield Case("tags_after_null", dynamic((0, 5), (22, 1)), pair)
    yield Case("missing_null", dynamic((6, 1), (11, 24)))
    for name, fields in (("outside", dict(offset=0x3000)), ("wrap", dict(offset=2**64 - 8)),
                         ("partial", dict(filesz=17)), ("empty", dict(filesz=0)),
                         ("over_memory", dict(memsz=16))):
        yield Case(f"dynamic_{name}", dynamic(segment=with_fields(DYNAMIC_HEADER, **fields)))
    yield Case("odd_dynamic_offset", dynamic(segment=with_fields(DYNAMIC_HEADER, offset=0x1011)), pair)


def build_include(cases):
    lines = ["// Generated by tools/mk_elf_validate_fixtures.py", ".balign 8", ".Lcases:"]
    # Share identical zero-extended payloads, including both actual 16 MiB boundary files.
    blobs = {}
    for index, case in enumerate(cases):
        prefix = bytes(case.data.rstrip(b"\0"))
        number, length = blobs.get(prefix, (len(blobs), 0))
        blobs[prefix] = number, max(length, len(case.data))
        lines.extend((f"// {case.name}",
                      f".long .Lblob{number} - .Lcases, {len(case.data)}",
                      f".long .Lname{index} - .Lcases, {int(case.layout is not None)}"))
        layout = case.layout or ElfLayout(0, 0, 0, 0, 0)
        lines.append(f".quad {layout.load_min_vaddr}, {layout.load_span}, {layout.entry_offset}")
        lines.append(f".long {layout.phoff}, {layout.phnum}")
    lines.append(".Lcases_end:")
    for index, case in enumerate(cases):
        units = [ord(c) for c in f"case: {case.name}\r\n\0"]
        lines.extend((f".Lname{index}:", ".short " + ", ".join(map(str, units))))
    for prefix, (number, length) in blobs.items():
        lines.extend((".balign 8", f".Lblob{number}:"))
        for offset in range(0, len(prefix), 16):
            block = prefix[offset:offset + 16]
            if any(block):
                lines.append(".byte " + ", ".join(map(str, block)))
            else:
                lines.append(f".zero {len(block)}")
        if length > len(prefix):
            lines.append(f".zero {length - len(prefix)}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("build/elf_validate_fixtures.inc"))
    args = parser.parse_args()
    cases = list(fixtures())
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.elf"
        for case in cases:
            path.write_bytes(case.data)
            try:
                layout = check_kernel_elf(path)
            except ElfError:
                layout = None
            if layout != case.layout:
                parser.exit(1, f"{case.name}: expected {case.layout}, host produced {layout}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(build_include(cases), encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
