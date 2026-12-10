# SPDX-License-Identifier: Apache-2.0
"""Check the restricted ELF image format used by the K18 ARM loader."""

import argparse
from dataclasses import dataclass
from pathlib import Path
import struct
import sys


ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
DYNAMIC_ENTRY = struct.Struct("<qQ")
UINT64_MAX = (1 << 64) - 1
PAGE_SIZE = 4096
MAX_PHNUM = 32
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_SPAN_BYTES = 32 * 1024 * 1024

ET_DYN = 3
EM_AARCH64 = 183
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
INERT_PROGRAM_HEADERS = frozenset({
    0,           # PT_NULL
    4,           # PT_NOTE
    6,           # PT_PHDR
    0x6474E550,  # PT_GNU_EH_FRAME
    0x6474E552,  # PT_GNU_RELRO
    0x6474E553,  # PT_GNU_PROPERTY
})

PF_X = 1
PF_W = 2
DT_NULL = 0
DT_TEXTREL = 22
DT_FLAGS = 30
DF_TEXTREL = 4
RELOCATION_TAGS = frozenset({
    2, 20, 23,     # DT_PLTRELSZ, DT_PLTREL, DT_JMPREL
    7, 8, 9,       # DT_RELA, DT_RELASZ, DT_RELAENT
    17, 18, 19,    # DT_REL, DT_RELSZ, DT_RELENT
    35, 36, 37,    # DT_RELRSZ, DT_RELR, DT_RELRENT
    0x6FFFFFF9, 0x6FFFFFFA,  # DT_RELACOUNT, DT_RELCOUNT
})
INERT_DYNAMIC_TAGS = frozenset({
    4, 5, 6, 10, 11,  # DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT
    21,              # DT_DEBUG
    DT_FLAGS,
    0x6FFFFEF5,      # DT_GNU_HASH
    0x6FFFFFFB,      # DT_FLAGS_1
})


class ElfError(ValueError):
    """A rejected image with a stable diagnostic code."""

    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class ElfLayout:
    load_min_vaddr: int
    load_span: int
    entry_offset: int
    phoff: int
    phnum: int


def checked_end(start, size, limit, code):
    if size > UINT64_MAX - start or start + size > limit:
        raise ElfError(code, f"range 0x{start:x} + 0x{size:x} exceeds 0x{limit:x}")
    return start + size


def check_dynamic(data, offset, filesz, memsz):
    if filesz > memsz or filesz % DYNAMIC_ENTRY.size:
        raise ElfError("dynamic_bounds", "invalid PT_DYNAMIC size")
    end = checked_end(offset, filesz, len(data), "dynamic_bounds")
    for position in range(offset, end, DYNAMIC_ENTRY.size):
        tag, value = DYNAMIC_ENTRY.unpack_from(data, position)
        if tag == DT_NULL:
            return
        if tag in RELOCATION_TAGS:
            if value:
                raise ElfError("dynamic_relocations", f"nonzero dynamic tag {tag:#x}")
        elif tag == DT_TEXTREL or (tag == DT_FLAGS and value & DF_TEXTREL):
            raise ElfError("dynamic_relocations", "dynamic text relocations")
        elif tag not in INERT_DYNAMIC_TAGS:
            raise ElfError("dynamic_tag", f"unsupported dynamic tag {tag:#x}")
    raise ElfError("dynamic_bounds", "missing DT_NULL terminator")


def check_kernel_elf(path, max_file_bytes=MAX_FILE_BYTES, max_span_bytes=MAX_SPAN_BYTES) -> ElfLayout:
    """Return the loader layout for an ELF file or raise ElfError."""
    if type(max_file_bytes) is not int or not 1 <= max_file_bytes < sys.maxsize:
        raise ElfError("file_limit", "max_file_bytes must be a positive integer below sys.maxsize")
    try:
        with Path(path).open("rb") as source:
            data = source.read(max_file_bytes + 1)
    except OSError as error:
        raise ElfError("file_read", str(error)) from error
    if not data or len(data) > max_file_bytes:
        raise ElfError("file_size", f"file must be 1 to {max_file_bytes} bytes")
    if len(data) < ELF_HEADER.size:
        raise ElfError("elf_header_size", "truncated ELF header")

    (ident, kind, machine, version, entry, phoff, _, _, ehsize, phentsize,
     phnum, _, _, _) = ELF_HEADER.unpack_from(data)
    if ident[:4] != b"\x7fELF":
        raise ElfError("elf_magic", "invalid ELF magic")
    if ident[4] != 2:
        raise ElfError("elf_class", "expected ELF64")
    if ident[5] != 1:
        raise ElfError("elf_endian", "expected little-endian encoding")
    if ident[6] != 1 or version != 1:
        raise ElfError("elf_version", "expected current ELF version")
    if kind != ET_DYN:
        raise ElfError("elf_type", "expected ET_DYN")
    if machine != EM_AARCH64:
        raise ElfError("elf_machine", "expected EM_AARCH64")
    if ehsize != ELF_HEADER.size:
        raise ElfError("elf_header_size", "invalid ELF header size")
    if phentsize != PROGRAM_HEADER.size:
        raise ElfError("ph_entry_size", "invalid program-header entry size")
    if not 1 <= phnum <= MAX_PHNUM:
        raise ElfError("ph_count", f"expected 1 to {MAX_PHNUM} program headers")
    if phoff < ehsize:
        raise ElfError("ph_bounds", "program headers overlap the ELF header")
    table_end = checked_end(phoff, phnum * phentsize, len(data), "ph_bounds")
    if entry & 3:
        raise ElfError("entry", "AArch64 entry must be 4-byte aligned")

    load_ranges = []
    has_entry = False
    for position in range(phoff, table_end, phentsize):
        kind, flags, offset, vaddr, _, filesz, memsz, align = PROGRAM_HEADER.unpack_from(
            data, position,
        )
        if kind == PT_DYNAMIC:
            check_dynamic(data, offset, filesz, memsz)
            continue
        if kind in INERT_PROGRAM_HEADERS or (kind == PT_GNU_STACK and not flags & PF_X):
            continue
        if kind != PT_LOAD:
            raise ElfError("forbidden_ph", f"unsupported program header {kind:#x}")

        if flags & PF_W and flags & PF_X:
            raise ElfError("load_wx", "writable and executable PT_LOAD")
        if filesz > memsz:
            raise ElfError("load_sizes", "PT_LOAD file size exceeds memory size")
        if (not 1 <= align <= PAGE_SIZE or align & (align - 1)
                or vaddr % PAGE_SIZE or offset % align != vaddr % align):
            raise ElfError("load_alignment", "invalid PT_LOAD alignment or congruence")
        checked_end(offset, filesz, len(data), "load_file_bounds")
        mem_end = checked_end(vaddr, memsz, UINT64_MAX, "load_memory_bounds")
        if memsz:
            page_end = checked_end(mem_end, -mem_end % PAGE_SIZE, UINT64_MAX, "load_memory_bounds")
            load_ranges.append((vaddr, page_end))
        # filesz <= memsz and the checked memory extent bound this addition.
        has_entry |= bool(flags & PF_X and vaddr <= entry < vaddr + filesz)

    if not has_entry:
        raise ElfError("entry", "entry is outside file-backed executable PT_LOAD data")
    load_ranges.sort()
    load_min = load_ranges[0][0]
    previous_end = load_min
    for start, end in load_ranges:
        if start < previous_end:
            raise ElfError("load_overlap", "PT_LOAD page ranges overlap")
        previous_end = end
    span = previous_end - load_min
    if span > max_span_bytes:
        raise ElfError("image_span", f"page-rounded load span exceeds {max_span_bytes} bytes")
    return ElfLayout(load_min, span, entry - load_min, phoff, phnum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        layout = check_kernel_elf(args.path)
    except ElfError as error:
        print(f"{args.path}: {error}", file=sys.stderr)
        return 1
    print(f"{args.path}: load base {layout.load_min_vaddr:#x}, span {layout.load_span:#x}, "
          f"entry offset {layout.entry_offset:#x}, {layout.phnum} program headers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
