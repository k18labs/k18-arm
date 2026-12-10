# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Test-only strict parser for QEMU virt GICv2/timer FDT evidence.

This host-side probe does not authorize guest MMIO. Product authorization must
come from the guest platform discovery and EFI map checks.
"""

import struct

try:
    from . import qemu_mmio_map_probe
except ImportError:
    import qemu_mmio_map_probe


def _cells(props, name, default=None):
    value = props.get(name)
    if value is None:
        if default is None:
            raise ValueError(f"missing {name}")
        return default
    if len(value) != 4:
        raise ValueError(f"invalid {name}")
    return struct.unpack(">I", value)[0]


def _compatible(node):
    value = node["props"].get("compatible")
    if not value or not value.endswith(b"\0"):
        raise ValueError("invalid compatible property")
    return value[:-1].split(b"\0")


def _enabled(nodes, index):
    seen = set()
    while index is not None:
        if index in seen or not 0 <= index < len(nodes):
            raise ValueError("invalid or cyclic FDT parent chain")
        seen.add(index)
        status = nodes[index]["props"].get("status")
        if status is not None and status not in (b"okay\0", b"ok\0"):
            return False
        index = nodes[index]["parent"]
    return True


def _decode_reg(value, address_cells, size_cells):
    stride = 4 * (address_cells + size_cells)
    if not value or len(value) % stride:
        raise ValueError("malformed GIC reg tuples")
    cells = struct.unpack(">" + "I" * (len(value) // 4), value)
    ranges = []
    for start in range(0, len(cells), address_cells + size_cells):
        base = 0
        for cell in cells[start:start + address_cells]:
            base = (base << 32) | cell
        size = 0
        for cell in cells[start + address_cells:start + address_cells + size_cells]:
            size = (size << 32) | cell
        if not size or base + size > 1 << 64:
            raise ValueError("invalid GIC range")
        ranges.append((base, size))
    return ranges


def discover_gicv2(nodes):
    """Decode the pinned direct-root QEMU GICv2 and EL1 physical timer PPI."""
    if not nodes or nodes[0]["name"] != "" or nodes[0]["parent"] is not None:
        raise ValueError("invalid FDT root")
    if nodes[0]["props"].get("compatible") != b"linux,dummy-virt\0":
        raise ValueError("unsupported FDT platform")
    root = nodes[0]["props"]
    address_cells = _cells(root, "#address-cells")
    size_cells = _cells(root, "#size-cells")
    if (address_cells, size_cells) != (2, 2):
        raise ValueError("unsupported QEMU root cell widths")

    gics = []
    timers = []
    for index, node in enumerate(nodes[1:], 1):
        if not _enabled(nodes, index):
            continue
        if "compatible" not in node["props"]:
            continue
        compatible = _compatible(node)
        if ("interrupt-controller" in node["props"]
                and any(item.startswith(b"arm,") and b"gic" in item
                        for item in compatible)):
            if node["parent"] != 0:
                raise ValueError("GIC must be a direct root child")
            if b"arm,cortex-a15-gic" not in compatible:
                raise ValueError("unsupported GIC version")
            gics.append((index, node))
        if b"arm,armv8-timer" in compatible:
            timers.append((index, node))
    if len(gics) != 1:
        raise ValueError("expected exactly one enabled GICv2 controller")
    if len(timers) != 1:
        raise ValueError("expected exactly one enabled architectural timer")

    cpus_nodes = [index for index, node in enumerate(nodes)
                  if node["parent"] == 0 and node["name"].split("@", 1)[0] == "cpus"]
    if len(cpus_nodes) > 1:
        raise ValueError("expected at most one root CPU container")
    cpu_count = 1
    if cpus_nodes:
        cpu_container = cpus_nodes[0]
        cpu_count = sum(
            1 for index, node in enumerate(nodes)
            if node["parent"] == cpu_container
            and node["props"].get("device_type") == b"cpu\0"
            and _enabled(nodes, index)
        )
        if not 1 <= cpu_count <= 8:
            raise ValueError("enabled CPU count is outside the supported range")

    gic_index, gic = gics[0]
    gic_props = gic["props"]
    if gic_props.get("interrupt-controller") != b"":
        raise ValueError("GIC is not marked as an interrupt controller")
    if _cells(gic_props, "#interrupt-cells") != 3:
        raise ValueError("unsupported GIC interrupt cell count")
    phandle = gic_props.get("phandle")
    if phandle is None or len(phandle) != 4:
        raise ValueError("missing or malformed GIC phandle")
    phandle_value, = struct.unpack(">I", phandle)
    if phandle_value == 0:
        raise ValueError("zero GIC phandle")
    phandles = {}
    for index, node in enumerate(nodes):
        node_values = []
        for key in ("phandle", "linux,phandle"):
            value = node["props"].get(key)
            if value is not None:
                if len(value) != 4:
                    raise ValueError("malformed FDT phandle")
                node_values.append(struct.unpack(">I", value)[0])
        if len(set(node_values)) > 1:
            raise ValueError("conflicting phandle aliases")
        for value in set(node_values):
            if value in phandles and phandles[value] != index:
                raise ValueError("duplicate FDT phandle")
            phandles[value] = index
    if phandle_value not in phandles:
        raise ValueError("GIC phandle was not retained")

    ranges = _decode_reg(gic_props.get("reg", b""), address_cells, size_cells)
    if len(ranges) != 2:
        raise ValueError("GICv2 must provide distributor and CPU-interface ranges")
    (dist_base, dist_size), (cpu_base, cpu_size) = ranges
    if (dist_base % 4096 or cpu_base % 4096 or dist_size < 0x1000
            or cpu_size < 0x1000 or dist_base + dist_size > cpu_base
            or cpu_base + cpu_size > 1 << 39):
        raise ValueError("invalid or overlapping GICv2 register ranges")

    timer_index, timer = timers[0]
    parent = timer_index
    timer_interrupt_parent = None
    while parent is not None:
        value = nodes[parent]["props"].get("interrupt-parent")
        if value is not None:
            if len(value) != 4:
                raise ValueError("malformed timer interrupt-parent")
            timer_interrupt_parent, = struct.unpack(">I", value)
            break
        parent = nodes[parent]["parent"]
    if timer_interrupt_parent != phandle_value:
        raise ValueError("timer interrupt-parent does not reference the GIC")
    interrupts = timer["props"].get("interrupts", b"")
    if len(interrupts) != 4 * 3 * 4:
        raise ValueError("timer must declare four three-cell timer interrupts")
    tuples = [struct.unpack_from(">III", interrupts, offset)
              for offset in range(0, len(interrupts), 12)]
    ppi_flags = (((1 << cpu_count) - 1) << 8) | 4
    expected = ((1, 13, ppi_flags), (1, 14, ppi_flags),
                (1, 11, ppi_flags), (1, 10, ppi_flags))
    if tuple(tuples) != expected:
        raise ValueError("unexpected architectural timer PPI tuples")
    return {
        "version": 2,
        "distributor": (dist_base, dist_size),
        "cpu_interface": (cpu_base, cpu_size),
        "timer_ppi": 16 + tuples[1][1],
        "timer_flags": tuples[1][2],
        "phandle": phandle_value,
    }


def prove_gic_mmio(gic, report):
    """Prove complete, rounded EFI type-11 coverage for both GIC windows."""
    descriptors = report.get("descriptors")
    if not isinstance(descriptors, list):
        raise ValueError("missing EFI descriptors")
    ordered = sorted(descriptors, key=lambda item: (item.get("start", -1),
                                                     item.get("end", -1)))
    previous_end = -1
    for descriptor in ordered:
        start, end, kind = (descriptor.get("start"), descriptor.get("end"),
                            descriptor.get("type"))
        if (not isinstance(start, int) or not isinstance(end, int)
                or not isinstance(kind, int) or start < 0 or end <= start
                or end > 1 << 64):
            raise ValueError("malformed EFI descriptor")
        if start < previous_end:
            raise ValueError("overlapping EFI descriptors")
        previous_end = end
    return qemu_mmio_map_probe.prove_coverage(
        [("gic-distributor", *gic["distributor"]),
         ("gic-cpu-interface", *gic["cpu_interface"])], report)
