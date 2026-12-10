#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build deterministic FDT v17 parser fixtures and an assembly include."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from dataclasses import replace
from pathlib import Path
import struct

MAGIC = 0xD00DFEED
BEGIN_NODE, END_NODE, PROP, NOP, END = 1, 2, 3, 4, 9
MAX_BLOB = 256 * 1024


@dataclass(frozen=True)
class Fixture:
    name: str
    data: bytes
    valid: bool
    nodes: int = 0
    properties: int = 0
    reservations: int = 0
    tokens: int = 0
    depth: int = 0
    reject_status: int = 0


def _align4(value: bytes) -> bytes:
    return value + bytes((-len(value)) & 3)


def make_tree(*, root_props=None, children=None, reservations=(), version=17,
              last_compatible=16, padding=0, root_name="", end_token=True,
              strings_override=None, struct_override=None, total_override=None,
              root_props_after_children=None) -> bytes:
    """Serialize a small valid tree; mutation arguments support hostile cases."""
    root_props = root_props if root_props is not None else [
        ("compatible", b"linux,dummy-virt\0qemu,virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
    ]
    children = children if children is not None else [
        ("chosen", [("bootargs", b"k18\0")]),
        ("pl011@9000000", [("compatible", b"arm,pl011\0"),
                            ("reg", struct.pack(">QQ", 0x09000000, 0x1000))]),
        ("virtio_mmio@a000000", [("compatible", b"virtio,mmio\0"),
                                  ("reg", struct.pack(">QQ", 0x0A000000, 0x200))]),
        ("memory@40000000", [("device_type", b"memory\0"),
                              ("reg", struct.pack(">QQ", 0x40000000, 0x10000000))]),
    ]
    root_props_after_children = root_props_after_children or []
    names = bytearray()
    name_offsets: dict[str, int] = {}
    def intern(name):
        if name not in name_offsets:
            name_offsets[name] = len(names)
            names.extend(name.encode() + b"\0")
        return name_offsets[name]
    def emit_node(name, props, children=(), props_after_children=()):
        children_raw = [emit_node(*child) for child in children]
        out = bytearray(struct.pack(">I", BEGIN_NODE))
        out += _align4(name.encode() + b"\0")
        for key, value in props:
            out += struct.pack(">III", PROP, len(value), intern(key)) + value
            out += bytes((-len(value)) & 3)
        for child in children_raw:
            out += child
        for key, value in props_after_children:
            out += struct.pack(">III", PROP, len(value), intern(key)) + value
            out += bytes((-len(value)) & 3)
        out += struct.pack(">I", END_NODE)
        return bytes(out)
    struct_block = emit_node(root_name, root_props, children, root_props_after_children) + (
        struct.pack(">I", END) if end_token else b"")
    if struct_override is not None:
        struct_block = struct_override
    reserve = b"".join(struct.pack(">QQ", a, s) for a, s in reservations) + struct.pack(">QQ", 0, 0)
    off_reserve = 40
    off_struct = (off_reserve + len(reserve) + 7) & ~7
    reserve += bytes(off_struct - (off_reserve + len(reserve)))
    off_strings = off_struct + len(struct_block)
    strings = bytes(strings_override) if strings_override is not None else bytes(names)
    total = off_strings + len(strings) + padding
    header = struct.pack(">10I", MAGIC, total if total_override is None else total_override,
                         off_struct, off_strings, off_reserve, version, last_compatible,
                         0, len(strings), len(struct_block))
    return header + reserve + struct_block + strings + bytes(padding)


def tree_stats(data: bytes) -> tuple[int, int, int, int, int]:
    header = struct.unpack_from(">10I", data)
    cursor = header[2]
    end = cursor + header[9]
    nodes = properties = tokens = depth = max_depth = 0
    while cursor + 4 <= end:
        token = struct.unpack_from(">I", data, cursor)[0]
        cursor += 4
        tokens += 1
        if token == BEGIN_NODE:
            nul = data.index(0, cursor, end)
            cursor = (nul + 4) & ~3
            nodes += 1
            depth += 1
            max_depth = max(max_depth, depth)
        elif token == END_NODE:
            depth -= 1
        elif token == PROP:
            length, _ = struct.unpack_from(">II", data, cursor)
            cursor += 8
            cursor = (cursor + length + 3) & ~3
            properties += 1
        elif token == END:
            break
    reserve_cursor = header[4]
    reservations = 0
    while reserve_cursor + 16 <= len(data):
        address, length = struct.unpack_from(">QQ", data, reserve_cursor)
        reserve_cursor += 16
        if address == 0 and length == 0:
            break
        reservations += 1
    return nodes, properties, reservations, tokens, max_depth


def fixtures() -> list[Fixture]:
    base = make_tree()
    cases = [Fixture("valid_qemu_profile", base, True, 5, 10, 0, 21, 2)]
    # These small mutations test header and structure rejection before semantic use.
    mutations = [
        ("bad_magic", base[:0] + struct.pack(">I", 0x12345678) + base[4:], False),
        ("version_too_old", make_tree(version=16), False),
        ("last_compatible_too_new", make_tree(last_compatible=18), False),
        ("total_size_over_limit", make_tree(total_override=MAX_BLOB + 1), False),
        ("structure_unterminated", make_tree(end_token=False), False),
        ("duplicate_root_compatible", make_tree(root_props=[("compatible", b"qemu,virt\0"),
                                                               ("compatible", b"qemu,virt\0")]), False),
        ("unterminated_compatible", make_tree(root_props=[("compatible", b"qemu,virt")]), False),
        ("address_cells_bad_width", make_tree(root_props=[("#address-cells", b"\0\0\0\1\0")]), False),
        ("reserve_overflow", make_tree(reservations=[(0xFFFFFFFFFFFFFFF0, 0x40)]), False),
    ]
    # Header-level corruptions preserve all other data and are stable byte-for-byte.
    bad_offset = bytearray(base); struct.pack_into(">I", bad_offset, 8, len(base) - 4)
    mutations.append(("structure_offset_oob", bytes(bad_offset), False))
    overlap = bytearray(base); struct.pack_into(">I", overlap, 16, struct.unpack_from(">I", base, 8)[0])
    mutations.append(("reserve_structure_overlap", bytes(overlap), False))
    structure_wrap = bytearray(base); struct.pack_into(">I", structure_wrap, 8, 0xFFFFFFF8)
    struct.pack_into(">I", structure_wrap, 36, 0x20)
    mutations.append(("structure_offset_wrap", bytes(structure_wrap), False))
    strings_wrap = bytearray(base); struct.pack_into(">I", strings_wrap, 12, 0xFFFFFFF8)
    struct.pack_into(">I", strings_wrap, 32, 0x20)
    mutations.append(("strings_offset_wrap", bytes(strings_wrap), False))
    reserve_wrap = bytearray(base); struct.pack_into(">I", reserve_wrap, 16, 0xFFFFFFF8)
    mutations.append(("reserve_offset_wrap", bytes(reserve_wrap), False))
    empty_root = struct.pack(">I", BEGIN_NODE) + bytes(4) + struct.pack(">I", END_NODE)
    mutations.append(("multiple_top_level_nodes",
                      make_tree(root_props=[], children=[], struct_override=
                                empty_root + empty_root + struct.pack(">I", END)), False))
    mutations.append(("property_after_child",
                      make_tree(root_props=[], children=[("child", [])],
                                root_props_after_children=[("compatible", b"qemu,virt\0")]), False))
    mutations.append(("root_name_nonempty",
                      make_tree(root_props=[], children=[], root_name="named-root"), False))
    property_value_oob = bytearray(base)
    struct_offset = struct.unpack_from(">I", base, 8)[0]
    struct.pack_into(">I", property_value_oob, struct_offset + 12, 0xFFFFFFFF)
    mutations.append(("property_value_oob", bytes(property_value_oob), False))
    rounded_value = bytearray(make_tree(root_props=[("status", b"x")], children=[]))
    struct.pack_into(">I", rounded_value, 36, 21)  # raw value ends at +21; rounded end is +24
    mutations.append(("property_rounded_end_oob", bytes(rounded_value), False))
    token_stream = (struct.pack(">I", BEGIN_NODE) + bytes(4) +
                    struct.pack(">I", NOP) * 8192 + struct.pack(">II", END_NODE, END))
    mutations.append(("token_over_limit",
                      make_tree(root_props=[], children=[], struct_override=token_stream), False))
    mutations.extend([
        ("empty_valid_root", make_tree(root_props=[], children=[]), True),
        ("cell_width_one", make_tree(root_props=[("#address-cells", struct.pack(">I", 1)),
                                                   ("#size-cells", struct.pack(">I", 1))], children=[]), True),
        ("cell_width_unsupported", make_tree(root_props=[("#address-cells", struct.pack(">I", 4))], children=[]), False),
    ])
    cpu = ("cpu@0", [("device_type", b"cpu\0"),
                     ("compatible", b"arm,cortex-a72\0"),
                     ("reg", struct.pack(">I", 0))])
    for name, size_cells, valid in (
        ("cpus_zero_size_cells", bytes(4), True),
        ("cpus_size_cells_unsupported", struct.pack(">I", 3), False),
        ("cpus_size_cells_bad_width", bytes(8), False),
    ):
        cpus = ("cpus", [("#address-cells", struct.pack(">I", 1)),
                         ("#size-cells", size_cells)], [cpu])
        mutations.append((name, make_tree(children=[cpus]), valid))
    interrupt_controller = ("interrupt-controller", [
        ("interrupt-controller", b""), ("#interrupt-cells", struct.pack(">I", 2)),
        ("#address-cells", bytes(4)),
    ])
    pci = ("pcie@10000000", [("compatible", b"pci-host-ecam-generic\0"),
                             ("#address-cells", struct.pack(">I", 3)),
                             ("#size-cells", struct.pack(">I", 2))])
    mutations.extend([
        ("interrupt_controller_zero_address_cells", make_tree(children=[interrupt_controller]), True),
        ("pci_three_address_cells", make_tree(children=[pci]), True),
    ])
    cases.extend(Fixture(name, data, valid) for name, data, valid in mutations)
    # Structural limit fixture exercises the parser cap without nondeterminism.
    deep = bytearray()
    for _ in range(34):
        deep += struct.pack(">I", BEGIN_NODE) + b"\0\0\0\0"
    deep += struct.pack(">I", END_NODE) * 34 + struct.pack(">I", END)
    cases.append(Fixture("depth_over_limit", make_tree(root_props=[], children=[], struct_override=deep), False))
    # Corrupt only the padding at the end of the root's compatible list.
    first_property = struct_offset + 8
    length = struct.unpack_from(">I", base, first_property + 4)[0]
    padding = first_property + 12 + length
    cases.append(Fixture("property_padding_nonzero",
                         base[:padding] + b"\x01" + base[padding + 1:], False))
    properties = [("flag", b"")]
    last_byte = bytearray(make_tree(root_props=properties, children=[],
                                    strings_override=b"flag\0x", padding=1))
    structure = struct.unpack_from(">I", last_byte, 8)[0]
    strings_bytes = struct.unpack_from(">I", last_byte, 32)[0]
    struct.pack_into(">I", last_byte, structure + 16, strings_bytes - 1)
    cases.append(Fixture("property_name_unterminated", bytes(last_byte), False, reject_status=8))
    empty_name = make_tree(root_props=properties, children=[], strings_override=b"\0")
    cases.append(Fixture("property_name_empty", empty_name, False, reject_status=8))
    return [replace(item, nodes=tree_stats(item.data)[0], properties=tree_stats(item.data)[1],
                    reservations=tree_stats(item.data)[2], tokens=tree_stats(item.data)[3],
                    depth=tree_stats(item.data)[4]) if item.valid else item for item in cases]


def emit_include(path: Path, items: list[Fixture]) -> None:
    lines = ["// Generated by tools/mk_fdt_fixtures.py; do not edit.",
             ".section .rdata,\"dr\"", ".p2align 3", ".globl k18_fdt_fixture_table", "k18_fdt_fixture_table:"]
    for index, item in enumerate(items):
        lines += [f"    .long .Lfdt_fixture_{index} - k18_fdt_fixture_table", f"    .long {len(item.data)}",
                  f"    .long {int(item.valid)}", f"    .long .Lfdt_name_{index} - k18_fdt_fixture_table",
                  f"    .long {item.nodes}", f"    .long {item.properties}", f"    .long {item.reservations}",
                  f"    .long {item.tokens}", f"    .long {item.depth}", f"    .long {item.reject_status}"]
    lines += ["    .zero 40"]
    for index, item in enumerate(items):
        lines += ["    .p2align 3", f".Lfdt_fixture_{index}:"]
        for start in range(0, len(item.data), 16):
            lines.append("    .byte " + ",".join(f"0x{x:02x}" for x in item.data[start:start + 16]))
        lines += [f".Lfdt_name_{index}:", "    .asciz \"" + item.name + "\""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="assembly include destination")
    args = parser.parse_args()
    items = fixtures()
    emit_include(args.output, items)
    print(f"generated {len(items)} fixtures; bytes={sum(len(f.data) for f in items)}; output={args.output}")


if __name__ == "__main__":
    main()
