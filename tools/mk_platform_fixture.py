#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Generate the compact ELF-side FDT fixture for platform assembly tests."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

from mk_fdt_fixtures import make_tree as make_fdt_tree


def make_tree(*, root_props=None, **kwargs):
    if root_props is None:
        root_props = [
            ("compatible", b"linux,dummy-virt\0"),
            ("#address-cells", struct.pack(">I", 2)),
            ("#size-cells", struct.pack(">I", 2)),
        ]
    return make_fdt_tree(root_props=root_props, **kwargs)


def timer_cpu_mask(children, flags):
    """Return a shallow FDT fixture copy with all four timer PPI flags set."""
    result = list(children)
    for index, (name, props, *nested) in enumerate(result):
        if name != "timer":
            continue
        updated = list(props)
        for prop_index, (key, value) in enumerate(updated):
            if key == "interrupts":
                tuples = list(struct.unpack(">12I", value))
                tuples[2::3] = [flags] * 4
                updated[prop_index] = (key, struct.pack(">12I", *tuples))
                result[index] = (name, updated, *nested)
                return result
    raise ValueError("timer fixture has no interrupts property")


def make_nested_tree(*, children, reservations=(), root_props=None):
    """Serialize the small nested reserved-memory cases used by Task 3 tests."""
    names = bytearray()
    offsets = {}

    def name_offset(name):
        if name not in offsets:
            offsets[name] = len(names)
            names.extend(name.encode("ascii") + b"\0")
        return offsets[name]

    def align4(data):
        return data + bytes((-len(data)) & 3)

    def emit_node(name, props, nested=()):
        raw = struct.pack(">I", 1) + align4(name.encode("ascii") + b"\0")
        for key, value in props:
            raw += struct.pack(">III", 3, len(value), name_offset(key))
            raw += align4(value)
        for child in nested:
            raw += emit_node(*child)
        return raw + struct.pack(">I", 2)

    if root_props is None:
        root_props = [
            ("compatible", b"linux,dummy-virt\0"),
            ("#address-cells", struct.pack(">I", 2)),
            ("#size-cells", struct.pack(">I", 2)),
        ]
    structure = emit_node("", root_props, children) + struct.pack(">I", 9)
    reserve = b"".join(struct.pack(">QQ", address, size)
                       for address, size in reservations) + struct.pack(">QQ", 0, 0)
    reserve_offset = 40
    structure_offset = (reserve_offset + len(reserve) + 7) & ~7
    reserve += bytes(structure_offset - (reserve_offset + len(reserve)))
    strings_offset = structure_offset + len(structure)
    total = strings_offset + len(names)
    header = struct.pack(">10I", 0xD00DFEED, total, structure_offset,
                         strings_offset, reserve_offset, 17, 16, 0,
                         len(names), len(structure))
    return header + reserve + structure + names


def fixture_cases():
    children = [
        ("chosen", [("bootargs", b"k18\0")]),
        ("pl011@9000000", [("compatible", b"arm,pl011\0"),
                            ("reg", struct.pack(">QQ", 0x09000000, 0x1000))]),
        ("virtio_mmio@a000000", [("compatible", b"virtio,mmio\0"),
                                  ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
                                  ("interrupts", struct.pack(">III", 0, 1, 4))]),
        ("memory@40000000", [("device_type", b"memory\0"),
                              ("reg", struct.pack(">QQ", 0x40000000, 0x10000000))]),
    ]
    dma_coherent_direct = list(children)
    dma_coherent_direct[2] = (dma_coherent_direct[2][0],
                              dma_coherent_direct[2][1] + [("dma-coherent", b"")])
    dma_noncoherent = list(children)
    dma_noncoherent[2] = (dma_noncoherent[2][0],
                          dma_noncoherent[2][1] + [("dma-noncoherent", b"")])
    dma_coherent_malformed = list(children)
    dma_coherent_malformed[2] = (
        dma_coherent_malformed[2][0],
        dma_coherent_malformed[2][1] + [("dma-coherent", b"\x01")])
    dma_coherent_duplicate = list(children)
    dma_coherent_duplicate[2] = (
        dma_coherent_duplicate[2][0],
        dma_coherent_duplicate[2][1] + [("dma-coherent", b""),
                                        ("dma-coherent", b"")])
    dma_coherency_conflict = list(children)
    dma_coherency_conflict[2] = (
        dma_coherency_conflict[2][0],
        dma_coherency_conflict[2][1] + [("dma-coherent", b""),
                                        ("dma-noncoherent", b"")])
    alternate_virtio = list(children)
    alternate_virtio[2] = ("virtio_mmio@b000000", [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0B000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 1, 4)),
    ])
    no_virtio = [children[0], children[1], children[3]]
    disabled = list(children)
    disabled[1] = (disabled[1][0], disabled[1][1] + [("status", b"disabled\0")])
    malformed = list(children)
    malformed[1] = (malformed[1][0], [
        ("compatible", b"arm,pl011\0"), ("reg", struct.pack(">Q", 0x09000000))])
    duplicate = list(children)
    duplicate.insert(2, ("pl011@9001000", [
        ("compatible", b"arm,pl011\0"),
        ("reg", struct.pack(">QQ", 0x09001000, 0x1000))]))
    malformed_interrupts = list(children)
    malformed_interrupts[2] = (malformed_interrupts[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
        ("interrupts", struct.pack(">II", 0, 1))])
    duplicate_virtio = list(children)
    duplicate_virtio.insert(3, ("virtio_mmio@a000000_dup", [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 2, 4))]))
    out_of_range_virtio = list(children)
    out_of_range_virtio[2] = (out_of_range_virtio[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x8000000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 1, 4))])
    multiple_virtio = list(children)
    multiple_virtio.insert(3, ("virtio_mmio@a000200", [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000200, 0x200)),
        ("interrupts", struct.pack(">III", 0, 2, 4))]))
    zero_spi_valid = list(children)
    zero_spi_valid[2] = (zero_spi_valid[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 0, 1))])
    bad_spi_number = list(children)
    bad_spi_number[2] = (bad_spi_number[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 988, 1))])
    bad_trigger_flags = list(children)
    bad_trigger_flags[2] = (bad_trigger_flags[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x200)),
        ("interrupts", struct.pack(">III", 0, 1, 5))])
    last_virtio_window = list(children)
    last_virtio_window[2] = (last_virtio_window[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A003E00, 0x200)),
        ("interrupts", struct.pack(">III", 0, 987, 1))])
    wrong_virtio_length = list(children)
    wrong_virtio_length[2] = (wrong_virtio_length[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000000, 0x100)),
        ("interrupts", struct.pack(">III", 0, 1, 4))])
    beyond_virtio_aperture = list(children)
    beyond_virtio_aperture[2] = (beyond_virtio_aperture[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x7FFFFFFFFF, 0x200)),
        ("interrupts", struct.pack(">III", 0, 1, 4))])
    unrounded_uart = list(children)
    unrounded_uart[1] = (unrounded_uart[1][0], [
        ("compatible", b"arm,pl011\0"),
        ("reg", struct.pack(">QQ", 0x09000000, 0x1001))])
    two_page_uart = list(children)
    two_page_uart[1] = (two_page_uart[1][0], [
        ("compatible", b"arm,pl011\0"),
        ("reg", struct.pack(">QQ", 0x09000000, 0x2000))])
    rounded_uart_overlap = list(children)
    rounded_uart_overlap[1] = (rounded_uart_overlap[1][0], [
        ("compatible", b"arm,pl011\0"),
        ("reg", struct.pack(">QQ", 0x09FFFFF0, 0x1000))])
    rounded_uart_overlap[2] = (rounded_uart_overlap[2][0], [
        ("compatible", b"virtio,mmio\0"),
        ("reg", struct.pack(">QQ", 0x0A000FF0, 0x200)),
        ("interrupts", struct.pack(">III", 0, 0, 1))])
    unaligned_root_props = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
        # 12-byte property header + 8-byte value shifts child property values
        # by 20 bytes, placing 64-bit cells at offsets 4 mod 8.
        ("k18,test-pad", bytes(8)),
    ]
    memory_mismatch = list(children)
    memory_mismatch[3] = (memory_mismatch[3][0], [
        ("device_type", b"memory\0"),
        ("reg", struct.pack(">QQ", 0x60000000, 0x10000000)),
    ])
    memory_overlaps_mmio = list(children)
    memory_overlaps_mmio[3] = (memory_overlaps_mmio[3][0], [
        ("device_type", b"memory\0"),
        ("reg", struct.pack(">QQ", 0x09000000, 0x1000)),
    ])
    malformed_memory_reg = list(children)
    malformed_memory_reg[3] = (malformed_memory_reg[3][0], [
        ("device_type", b"memory\0"),
        ("reg", struct.pack(">Q", 0x40000000)),
    ])
    reserved_static = list(children) + [(
        "reserved-memory",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2)), ("ranges", b"")],
        [("secure@42000000", [("reg", struct.pack(">QQ", 0x42000000, 0x1000)),
                               ("no-map", b"")])],
    )]
    reserved_dynamic = list(children) + [(
        "reserved-memory",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2)), ("ranges", b"")],
        [("dynamic", [("size", struct.pack(">QQ", 0, 0x1000))])],
    )]
    reserved_missing_ranges = list(children) + [(
        "reserved-memory",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2))],
        [("secure@42000000", [("reg", struct.pack(">QQ", 0x42000000, 0x1000)),
                               ("no-map", b"")])],
    )]
    reserved_bad_cells = list(children) + [(
        "reserved-memory",
        [("#address-cells", struct.pack(">I", 1)),
         ("#size-cells", struct.pack(">I", 2)), ("ranges", b"")],
        [("secure@42000000", [("reg", struct.pack(">QQ", 0x42000000, 0x1000))])],
    )]
    timer_root_props = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
        ("interrupt-parent", struct.pack(">I", 0x8002)),
    ]
    timer_node = ("timer", [
        ("compatible", b"arm,armv8-timer\0arm,armv7-timer\0"),
        ("interrupts", struct.pack(">IIIIIIIIIIII",
                                   1, 13, 0x104, 1, 14, 0x104,
                                   1, 11, 0x104, 1, 10, 0x104)),
    ])
    gic_node = ("intc@8000000", [
        ("compatible", b"arm,cortex-a15-gic\0"),
        ("interrupt-controller", b""),
        ("#interrupt-cells", struct.pack(">I", 3)),
        ("phandle", struct.pack(">I", 0x8002)),
        ("reg", struct.pack(">QQQQ", 0x08000000, 0x10000,
                             0x08010000, 0x10000)),
    ])
    with_timer = list(children) + [timer_node, gic_node]
    duplicate_timers = list(with_timer) + [
        ("timer-copy", timer_node[1]),
    ]
    timer_missing_gic = list(children) + [timer_node]
    timer_bad_parent_root = list(timer_root_props)
    timer_bad_parent_root[-1] = ("interrupt-parent", struct.pack(">I", 0x8003))
    timer_bad_ppi = list(with_timer)
    timer_bad_ppi[-2] = (timer_node[0], [timer_node[1][0],
                                         ("interrupts", struct.pack(">IIIIIIIIIIII",
                                              1, 13, 0x104, 1, 15, 0x104,
                                              1, 11, 0x104, 1, 10, 0x104))])
    timer_short_interrupts = list(with_timer)
    timer_short_interrupts[-2] = (timer_node[0], [timer_node[1][0],
                                                 ("interrupts", struct.pack(">III", 1, 14, 0x104))])
    gic_missing_ranges = list(with_timer)
    gic_missing_ranges[-1] = (gic_node[0], gic_node[1][:-1])
    gic_overlap = list(with_timer)
    gic_overlap[-1] = (gic_node[0], gic_node[1][:-1] + [
        ("reg", struct.pack(">QQQQ", 0x08000000, 0x10000,
                             0x08000000, 0x10000))])
    gic_unaligned = list(with_timer)
    gic_unaligned[-1] = (gic_node[0], gic_node[1][:-1] + [
        ("reg", struct.pack(">QQQQ", 0x08000001, 0x10000,
                             0x08010000, 0x10000))])
    gic_bad_cells = list(with_timer)
    gic_bad_cells[-1] = (gic_node[0], [
        ("compatible", b"arm,cortex-a15-gic\0"),
        ("interrupt-controller", b""),
        ("#interrupt-cells", struct.pack(">I", 2)),
        ("phandle", struct.pack(">I", 0x8002)),
        ("reg", struct.pack(">QQQQ", 0x08000000, 0x10000,
                             0x08010000, 0x10000)),
    ])
    gic_duplicate_phandle = list(with_timer)
    gic_duplicate_phandle[-1] = (gic_node[0], gic_node[1] + [
        ("linux,phandle", struct.pack(">I", 0x8003))])
    duplicate_gic = list(with_timer) + [
        ("intc@9000000", [
            ("compatible", b"arm,cortex-a15-gic\0"),
            ("interrupt-controller", b""),
            ("#interrupt-cells", struct.pack(">I", 3)),
            ("phandle", struct.pack(">I", 0x8003)),
            ("reg", struct.pack(">QQQQ", 0x09000000, 0x10000,
                                 0x09010000, 0x10000)),
        ])]
    one_cell_root = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 1)),
        ("#size-cells", struct.pack(">I", 1)),
    ]
    one_cell_children = [
        children[0],
        (children[1][0], [("compatible", b"arm,pl011\0"),
                          ("reg", struct.pack(">II", 0x09000000, 0x1000))]),
        (children[2][0], [("compatible", b"virtio,mmio\0"),
                          ("reg", struct.pack(">II", 0x0A000000, 0x200)),
                          ("interrupts", struct.pack(">III", 0, 1, 4))]),
        (children[3][0], [("device_type", b"memory\0"),
                          ("reg", struct.pack(">II", 0x40000000, 0x10000000))]),
    ]
    unsupported_cells_root = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 3)),
        ("#size-cells", struct.pack(">I", 2)),
    ]
    wrong_root_profile = [
        ("compatible", b"qemu,virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
    ]
    singleton_root_profile = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
    ]
    extra_root_profile = [
        ("compatible", b"linux,dummy-virt\0acme,profile\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
    ]
    nonidentity_bus = list(children)
    nonidentity_bus.pop(1)
    nonidentity_bus.append((
        "bus@0",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2)),
         ("ranges", struct.pack(">QQQ", 0, 0x10000000, 0x10000000))],
        [("pl011@9000000", [("compatible", b"arm,pl011\0"),
                            ("reg", struct.pack(">QQ", 0x09000000, 0x1000))])],
    ))
    identity_bus = list(children)
    identity_bus.pop(1)
    identity_bus.append((
        "bus@0",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2)), ("ranges", b"")],
        [("pl011@9000000", [("compatible", b"arm,pl011\0"),
                            ("reg", struct.pack(">QQ", 0x09000000, 0x1000))])],
    ))
    missing_ranges_bus = list(identity_bus)
    bus = missing_ranges_bus[-1]
    missing_ranges_bus[-1] = (bus[0], bus[1][:-1], bus[2])
    one_cell_identity_bus = list(children)
    one_cell_identity_bus.pop(1)
    one_cell_identity_bus.append((
        "bus@0",
        [("#address-cells", struct.pack(">I", 1)),
         ("#size-cells", struct.pack(">I", 1)), ("ranges", b"")],
        [("pl011@9000000", [("compatible", b"arm,pl011\0"),
                            ("reg", struct.pack(">II", 0x09000000, 0x1000))])],
    ))
    disabled_identity_bus = list(identity_bus)
    bus = disabled_identity_bus[-1]
    disabled_identity_bus[-1] = (bus[0], bus[1] + [("status", b"disabled\0")], bus[2])
    cases = [
        ("valid", make_tree(children=children), 0, 1),
        ("alternate_virtio_base", make_tree(children=alternate_virtio), 0, 1),
        ("no_virtio", make_tree(children=no_virtio), 0, 0),
        ("unaligned_64bit_cells", make_tree(root_props=unaligned_root_props,
                                             children=children), 0, 1),
        ("no_pl011", make_tree(children=[children[0], children[2], children[3]]), 8, 0),
        ("disabled_pl011", make_tree(children=disabled), 8, 0),
        ("duplicate_pl011", make_tree(children=duplicate), 8, 1),
        ("malformed_reg", make_tree(children=malformed), 5, 1),
        ("malformed_interrupts", make_tree(children=malformed_interrupts), 5, 0),
        ("duplicate_virtio", make_tree(children=duplicate_virtio), 8, 0),
        ("out_of_range_virtio", make_tree(children=out_of_range_virtio), 8, 0),
        ("multiple_virtio", make_tree(children=multiple_virtio), 0, 2),
        ("zero_spi_valid", make_tree(children=zero_spi_valid), 0, 1),
        ("bad_spi_number", make_tree(children=bad_spi_number), 5, 0),
        ("bad_trigger_flags", make_tree(children=bad_trigger_flags), 5, 0),
        ("last_virtio_window", make_tree(children=last_virtio_window), 0, 1),
        ("wrong_virtio_length", make_tree(children=wrong_virtio_length), 8, 0),
        ("beyond_virtio_aperture", make_tree(children=beyond_virtio_aperture), 8, 0),
        ("uart_rounded_mmio_gap", make_tree(children=unrounded_uart), 7, 1),
        ("uart_adjacent_mmio", make_tree(children=two_page_uart), 0, 1),
        ("uart_conflicting_ram_descriptor", make_tree(children=two_page_uart), 7, 1),
        ("uart_rounded_virtio_overlap", make_tree(children=rounded_uart_overlap), 8, 1),
        ("memory_map_mismatch", make_tree(children=memory_mismatch), 8, 1),
        ("memory_overlaps_mmio", make_tree(children=memory_overlaps_mmio), 8, 1),
        ("memory_contains_type9_fdt", make_tree(children=children), 0, 1),
        ("memory_contains_unusable_fdt_pages", make_tree(children=children), 8, 0),
        ("memory_contains_acpi_nvs_fdt_pages", make_tree(children=children), 8, 0),
        ("memory_contains_mmio_fdt_pages", make_tree(children=children), 8, 0),
        ("memory_contains_unknown_fdt_pages", make_tree(children=children), 8, 0),
        ("malformed_memory_reg", make_tree(children=malformed_memory_reg), 5, 1),
        ("memreserve_entry", make_tree(children=children,
                                        reservations=[(0x41000000, 0x1000)]), 0, 1),
        ("static_reserved_memory", make_nested_tree(children=reserved_static), 0, 1),
        ("dynamic_reserved_memory", make_nested_tree(children=reserved_dynamic), 8, 1),
        ("reserved_missing_ranges", make_nested_tree(children=reserved_missing_ranges), 8, 1),
        ("reserved_memory_cell_mismatch", make_nested_tree(children=reserved_bad_cells), 8, 1),
        ("single_timer", make_tree(root_props=timer_root_props, children=with_timer), 0, 1),
        ("duplicate_timer", make_tree(root_props=timer_root_props, children=duplicate_timers), 8, 1),
        ("timer_missing_gic", make_tree(root_props=timer_root_props, children=timer_missing_gic), 8, 1),
        ("timer_bad_parent", make_tree(root_props=timer_bad_parent_root, children=with_timer), 8, 1),
        ("timer_bad_ppi", make_tree(root_props=timer_root_props, children=timer_bad_ppi), 8, 1),
        ("timer_short_interrupts", make_tree(root_props=timer_root_props, children=timer_short_interrupts), 5, 1),
        ("gic_missing_ranges", make_tree(root_props=timer_root_props, children=gic_missing_ranges), 5, 1),
        ("gic_overlap", make_tree(root_props=timer_root_props, children=gic_overlap), 8, 1),
        ("gic_unaligned", make_tree(root_props=timer_root_props, children=gic_unaligned), 8, 1),
        ("gic_bad_cells", make_tree(root_props=timer_root_props, children=gic_bad_cells), 8, 1),
        ("gic_duplicate_phandle", make_tree(root_props=timer_root_props, children=gic_duplicate_phandle), 5, 1),
        ("duplicate_gic", make_tree(root_props=timer_root_props, children=duplicate_gic), 8, 1),
        ("gic_mmio_unproven", make_tree(root_props=timer_root_props, children=with_timer), 7, 1),
        ("one_cell_reg_tuples", make_tree(root_props=one_cell_root,
                                           children=one_cell_children), 0, 1),
        ("unsupported_root_cells", make_tree(root_props=unsupported_cells_root,
                                              children=children), 8, 0),
        ("wrong_root_profile", make_tree(root_props=wrong_root_profile,
                                           children=children), 8, 1),
        ("singleton_root_profile", make_tree(root_props=singleton_root_profile,
                                               children=children), 0, 1),
        ("root_profile_extra_entry", make_tree(root_props=extra_root_profile,
                                                 children=children), 8, 1),
        ("nonidentity_device_bus", make_nested_tree(children=nonidentity_bus), 8, 1),
        ("identity_device_bus", make_nested_tree(children=identity_bus), 0, 1),
        ("missing_bus_ranges", make_nested_tree(children=missing_ranges_bus), 8, 1),
        ("one_cell_identity_bus", make_nested_tree(children=one_cell_identity_bus), 0, 1),
        ("disabled_identity_bus", make_nested_tree(children=disabled_identity_bus), 8, 1),
        ("reservation_list_overflow", make_tree(children=children,
                                                  reservations=[(0x41000000 + i * 0x2000,
                                                                 0x1000)
                                                                for i in range(65)]), 8, 1),
    ]
    # Use the declared tuple widths, so rejection must come from the selected
    # PL011 bus width check instead of a later tuple-length mismatch.
    bus_name, _, _ = identity_bus[-1]
    for name, address, size in (
        ("device_bus_zero_address_cells", (), (0, 0x1000)),
        ("device_bus_three_address_cells", (0, 0, 0x09000000), (0, 0x1000)),
        ("device_bus_zero_size_cells", (0, 0x09000000), ()),
    ):
        bus_props = [("#address-cells", struct.pack(">I", len(address))),
                     ("#size-cells", struct.pack(">I", len(size))), ("ranges", b"")]
        uart_props = [("compatible", b"arm,pl011\0"),
                      ("reg", struct.pack(">" + "I" * (len(address) + len(size)),
                                          *address, *size))]
        bus = (bus_name, bus_props, [(children[1][0], uart_props)])
        cases.append((name, make_nested_tree(children=identity_bus[:-1] + [bus]), 8, 0))
    root_coherent_props = [
        ("compatible", b"linux,dummy-virt\0"),
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 2)),
        ("dma-coherent", b""),
    ]
    dma_interconnect_override = list(children)
    dma_interconnect_override[2] = (
        dma_interconnect_override[2][0],
        dma_interconnect_override[2][1] + [
            ("interconnects", struct.pack(">I", 2)),
            ("interconnect-names", b"dma-mem\0"),
        ])
    dma_interconnect_ancestor_children = list(children)
    dma_interconnect_ancestor_children[2] = (
        "bus@0",
        [("#address-cells", struct.pack(">I", 2)),
         ("#size-cells", struct.pack(">I", 2)),
         ("ranges", b""),
         ("interconnects", struct.pack(">I", 2)),
         ("interconnect-names", b"dma-mem\0")],
        [children[2]])
    dma_coherent_repeated = list(dma_coherent_direct)
    smp_children = list(children) + [
        ("cpus", [("#address-cells", struct.pack(">I", 2)),
                  ("#size-cells", struct.pack(">I", 0))], [
            ("cpu@0", [("device_type", b"cpu\0"),
                       ("reg", struct.pack(">Q", 0))]),
            ("cpu@1", [("device_type", b"cpu\0"),
                       ("reg", struct.pack(">Q", 1)),
                       ("enable-method", b"psci\0")]),
        ]),
        ("psci", [("compatible", b"arm,psci-1.0\0"),
                   ("method", b"hvc\0")]),
    ]
    smp_timer_two_cpu = timer_cpu_mask(
        list(with_timer) + smp_children[-2:], 0x304)
    smp_timer_bad_cpu_mask = list(with_timer) + smp_children[-2:]
    smp_missing_method = list(smp_children)
    smp_missing_method[-1] = ("psci", [("compatible", b"arm,psci-1.0\0")])
    smp_bad_cpu_widths = list(smp_children)
    smp_bad_cpu_widths[-2] = ("cpus", [("#size-cells", struct.pack(">I", 0))],
                              smp_children[-2][2])
    smp_duplicate_mpidr = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_duplicate_mpidr[-2] = (
        smp_cpus[0], smp_cpus[1], [smp_cpus[2][0],
                                   (smp_cpus[2][1][0],
                                    [("device_type", b"cpu\0"),
                                     ("reg", struct.pack(">Q", 0))])])
    smp_bad_cpu_reg = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_bad_cpu_reg[-2] = (
        smp_cpus[0], smp_cpus[1], [smp_cpus[2][0],
                                   (smp_cpus[2][1][0],
                                    [("device_type", b"cpu\0"),
                                     ("reg", struct.pack(">I", 1)),
                                     ("enable-method", b"psci\0")])])
    smp_too_many_cpus = list(children) + [
        ("cpus", [("#address-cells", struct.pack(">I", 2)),
                  ("#size-cells", struct.pack(">I", 0))],
         [(f"cpu@{i:x}", [("device_type", b"cpu\0"),
                           ("reg", struct.pack(">Q", i))] +
          ([("enable-method", b"psci\0")] if i else []))
          for i in range(9)]),
        ("psci", [("compatible", b"arm,psci-1.0\0"),
                   ("method", b"hvc\0")]),
    ]
    smp_smc = list(smp_children)
    smp_smc[-1] = ("psci", [("compatible", b"arm,psci-1.0\0"),
                            ("method", b"smc\0")])
    smp_disabled_psci = list(smp_children)
    smp_disabled_psci[-1] = (
        "psci", smp_children[-1][1] + [("status", b"disabled\0")])
    smp_disabled_psci_one_cpu = list(smp_children)
    smp_disabled_psci_one_cpu[-1] = smp_disabled_psci[-1]
    smp_disabled_psci_one_cpu[-2] = (
        "cpus", smp_children[-2][1], [smp_children[-2][2][0]])
    smp_active_disabled_psci = list(smp_children) + [
        ("psci", [("compatible", b"arm,psci-0.2\0"),
                  ("method", b"smc\0"), ("status", b"disabled\0")])]
    smp_disabled_cpu = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_disabled_cpu[-2] = (
        smp_cpus[0], smp_cpus[1], [smp_cpus[2][0],
                                   (smp_cpus[2][1][0],
                                    [("device_type", b"cpu\0"),
                                     ("reg", struct.pack(">Q", 1)),
                                     ("status", b"disabled\0")])])
    smp_missing_boot = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_missing_boot[-2] = (
        smp_cpus[0], smp_cpus[1], [
            (smp_cpus[2][0][0], [("device_type", b"cpu\0"),
                                 ("reg", struct.pack(">Q", 1)),
                                 ("enable-method", b"psci\0")]),
            (smp_cpus[2][1][0], [("device_type", b"cpu\0"),
                                 ("reg", struct.pack(">Q", 2)),
                                 ("enable-method", b"psci\0")])])
    smp_duplicate_psci = list(smp_children) + [smp_children[-1]]
    smp_missing_enable_method = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_missing_enable_method[-2] = (
        smp_cpus[0], smp_cpus[1], [smp_cpus[2][0],
                                   (smp_cpus[2][1][0],
                                    [("device_type", b"cpu\0"),
                                     ("reg", struct.pack(">Q", 1))])])
    smp_unknown_conduit = list(smp_children)
    smp_unknown_conduit[-1] = ("psci", [("compatible", b"arm,psci-1.0\0"),
                                        ("method", b"fid\0")])
    smp_boot_last = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_boot_last[-2] = (smp_cpus[0], smp_cpus[1],
                         [smp_cpus[2][1], smp_cpus[2][0]])
    smp_disabled_cpu_container = list(smp_children)
    smp_cpus = smp_children[-2]
    smp_disabled_cpu_container[-2] = (
        smp_cpus[0], smp_cpus[1] + [("status", b"disabled\0")], smp_cpus[2])
    cases.extend([
        ("dma_coherent_direct", make_tree(children=dma_coherent_direct), 0, 1),
        ("dma_coherent_ancestor", make_tree(root_props=root_coherent_props,
                                              children=children), 0, 1),
        ("dma_coherent_repeated_ancestor",
         make_tree(root_props=root_coherent_props, children=dma_coherent_repeated), 0, 1),
        ("dma_interconnect_override",
         make_tree(root_props=root_coherent_props,
                   children=dma_interconnect_override), 0, 1),
        ("dma_interconnect_ancestor_override",
         make_nested_tree(root_props=root_coherent_props,
                          children=dma_interconnect_ancestor_children), 0, 1),
        ("dma_coherency_unknown", make_tree(children=children), 0, 1),
        ("dma_noncoherent", make_tree(children=dma_noncoherent), 0, 1),
        ("dma_coherent_malformed_value",
         make_tree(children=dma_coherent_malformed), 5, 0),
        ("dma_coherent_duplicate", make_tree(children=dma_coherent_duplicate), 5, 0),
        ("dma_coherency_conflict", make_tree(children=dma_coherency_conflict), 5, 0),
        ("dma_parent_out_of_range", make_tree(children=children), 5, 0),
        ("dma_parent_cycle", make_tree(children=children), 5, 0),
        # No /cpus or PSCI remains a valid CPU0-only profile; these cases
        # exercise discovery metadata without starting another processor.
        ("smp_valid_psci", make_tree(children=smp_children), 0, 1),
        ("smp_active_disabled_psci",
         make_tree(children=smp_active_disabled_psci), 0, 1),
        ("smp_missing_psci_method", make_tree(children=smp_missing_method), 5, 1),
        ("smp_bad_cpu_widths", make_tree(children=smp_bad_cpu_widths), 5, 1),
        ("smp_duplicate_mpidr", make_tree(children=smp_duplicate_mpidr), 5, 1),
        ("smp_bad_cpu_reg", make_tree(children=smp_bad_cpu_reg), 5, 1),
        ("smp_too_many_cpus", make_tree(children=smp_too_many_cpus), 8, 1),
        ("smp_valid_smc", make_tree(children=smp_smc), 0, 1),
        ("smp_disabled_psci", make_tree(children=smp_disabled_psci), 8, 1),
        ("smp_disabled_psci_single_cpu",
         make_tree(children=smp_disabled_psci_one_cpu), 0, 1),
        ("smp_disabled_cpu_container",
         make_tree(children=smp_disabled_cpu_container), 0, 1),
        ("smp_disabled_cpu", make_tree(children=smp_disabled_cpu), 0, 1),
        ("smp_missing_boot_cpu", make_tree(children=smp_missing_boot), 5, 1),
        ("smp_duplicate_psci", make_tree(children=smp_duplicate_psci), 5, 1),
        ("smp_missing_enable_method", make_tree(children=smp_missing_enable_method), 8, 1),
        ("smp_unknown_conduit", make_tree(children=smp_unknown_conduit), 8, 1),
        ("smp_boot_last", make_tree(children=smp_boot_last), 0, 1),
        ("smp_timer_two_cpu", make_tree(root_props=timer_root_props,
                                         children=smp_timer_two_cpu), 0, 1),
        ("smp_timer_bad_cpu_mask",
         make_tree(root_props=timer_root_props, children=smp_timer_bad_cpu_mask), 8, 1),
    ])
    reservation_counts = {"memreserve_entry": 1, "static_reserved_memory": 1}
    timer_nodes = {"single_timer": 6, "duplicate_timer": 6,
                   "smp_timer_two_cpu": 6,
                   "timer_missing_gic": 6, "timer_bad_parent": 6,
                   "timer_bad_ppi": 6, "timer_short_interrupts": 6,
                   "gic_missing_ranges": 6, "gic_overlap": 6,
                   "gic_unaligned": 6, "gic_bad_cells": 6,
                   "gic_duplicate_phandle": 6, "duplicate_gic": 6,
                   "gic_mmio_unproven": 6}
    map_cases = {"uart_adjacent_mmio": 1,
                 "uart_conflicting_ram_descriptor": 2,
                 "uart_rounded_virtio_overlap": 3,
                 "single_timer": 4, "gic_mmio_unproven": 5,
                 "smp_timer_two_cpu": 4, "smp_timer_bad_cpu_mask": 4,
                 "memory_contains_type9_fdt": 9,
                 "memory_contains_unusable_fdt_pages": 8,
                 "memory_contains_acpi_nvs_fdt_pages": 10,
                 "memory_contains_mmio_fdt_pages": 11,
                 "memory_contains_unknown_fdt_pages": 0xFFFFFFFF}
    coherent_masks = {"dma_coherent_direct": 1, "dma_coherent_ancestor": 1,
                      "dma_coherent_repeated_ancestor": 1}
    parent_corruptions = {"dma_parent_out_of_range": 1, "dma_parent_cycle": 2}
    return [(name, blob, status, virtio, reservation_counts.get(name, 0),
             timer_nodes.get(name, 0), map_cases.get(name, 0),
             coherent_masks.get(name, 0), parent_corruptions.get(name, 0))
            for name, blob, status, virtio in cases]


def render() -> str:
    cases = fixture_cases()
    smp_expected = {"valid": 2, "smp_valid_psci": 1, "smp_valid_smc": 3,
                    "smp_disabled_cpu": 4, "smp_boot_last": 5,
                    "smp_disabled_psci_single_cpu": 6,
                    "smp_disabled_cpu_container": 2}
    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        "// Modified by K18 ARM contributors in 2026.",
        "// Generated by tools/mk_platform_fixture.py; do not edit.",
        '.section .rodata,"a"',
        ".balign 8",
        ".global k18_platform_fixture_table",
        "k18_platform_fixture_table:",
    ]
    for (name, data, expected, virtio_count, reservation_count, timer_node,
         map_case, coherent_mask, parent_corruption) in cases:
        if name == "alternate_virtio_base":
            lines += [".global k18_platform_fixture_alternate_virtio_entry",
                      "k18_platform_fixture_alternate_virtio_entry:"]
        lines += [f"    .long .Lplatform_fdt_{name} - k18_platform_fixture_table",
                  f"    .long {len(data)}", f"    .long {expected}", f"    .long {virtio_count}",
                  f"    .long {reservation_count}", f"    .long {timer_node}",
                  f"    .long {map_case}", f"    .long {coherent_mask}",
                  f"    .long {parent_corruption}",
                  f"    .long {smp_expected.get(name, 0)}"]
    lines += ["    .zero 40", ".global k18_platform_fixture_count",
              "k18_platform_fixture_count:", f"    .long {len(cases)}"]
    for (name, data, _expected, _virtio_count, _reservation_count, _timer_node,
         _map_case, _coherent_mask, _parent_corruption) in cases:
        lines += ["    .balign 8", f".Lplatform_fdt_{name}:"]
        for start in range(0, len(data), 16):
            lines.append("    .byte " + ",".join(f"0x{byte:02x}" for byte in data[start:start + 16]))
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(), encoding="ascii")
    print(f"generated platform FDT fixture matrix ({len(fixture_cases())} cases): {args.output}")


if __name__ == "__main__":
    main()
