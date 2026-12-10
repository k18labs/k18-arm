# SPDX-License-Identifier: Apache-2.0
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qemu_gic_probe


def be32(*values):
    return struct.pack(">" + "I" * len(values), *values)


def fixture(cpu_count=1):
    root = {
        "compatible": b"linux,dummy-virt\0",
        "#address-cells": be32(2), "#size-cells": be32(2),
        "interrupt-parent": be32(0x8002),
    }
    gic = {
        "compatible": b"arm,cortex-a15-gic\0",
        "interrupt-controller": b"", "#interrupt-cells": be32(3),
        "phandle": be32(0x8002),
        "reg": be32(0, 0x08000000, 0, 0x10000,
                    0, 0x08010000, 0, 0x10000),
    }
    timer = {
        "compatible": b"arm,armv8-timer\0arm,armv7-timer\0",
        "interrupts": bytearray(be32(1, 13, 0x104, 1, 14, 0x104,
                                      1, 11, 0x104, 1, 10, 0x104)),
    }
    nodes = [
        {"name": "", "parent": None, "props": root},
        {"name": "intc@8000000", "parent": 0, "props": gic},
        {"name": "timer", "parent": 0, "props": timer},
    ]
    if cpu_count > 1:
        cpus_index = len(nodes)
        nodes.append({"name": "cpus", "parent": 0,
                      "props": {"#address-cells": be32(1), "#size-cells": be32(0)}})
        for affinity in range(cpu_count):
            nodes.append({"name": f"cpu@{affinity:x}", "parent": cpus_index,
                          "props": {"device_type": b"cpu\0", "reg": be32(affinity)}})
        flags = (((1 << cpu_count) - 1) << 8) | 4
        raw = timer["interrupts"]
        decoded = list(struct.unpack(">12I", raw))
        decoded[2::3] = [flags] * 4
        timer["interrupts"] = bytearray(struct.pack(">12I", *decoded))
    return nodes


def mmio_report():
    return {"descriptors": [
        {"start": 0x08000000, "end": 0x08020000, "type": 11},
    ], "ram": []}


class QemuGicProbeTests(unittest.TestCase):
    def test_decodes_pinned_gicv2_windows_and_nonsecure_physical_timer_ppi(self):
        gic = qemu_gic_probe.discover_gicv2(fixture())
        self.assertEqual(gic["version"], 2)
        self.assertEqual(gic["distributor"], (0x08000000, 0x10000))
        self.assertEqual(gic["cpu_interface"], (0x08010000, 0x10000))
        self.assertEqual(gic["timer_ppi"], 30)
        self.assertEqual(gic["timer_flags"], 0x104)
        proofs = qemu_gic_probe.prove_gic_mmio(gic, mmio_report())
        self.assertEqual([proof["status"] for proof in proofs],
                         ["approved", "approved"])

    def test_rejects_missing_or_malformed_gic_ranges(self):
        for change in (None, b"", be32(0, 0x08000000, 0, 0x10000)):
            with self.subTest(reg=change):
                nodes = fixture()
                if change is None:
                    del nodes[1]["props"]["reg"]
                else:
                    nodes[1]["props"]["reg"] = change
                with self.assertRaisesRegex(ValueError, "reg|GICv2 must provide"):
                    qemu_gic_probe.discover_gicv2(nodes)

    def test_rejects_duplicate_controllers_and_phandles(self):
        nodes = fixture()
        extra = dict(nodes[1])
        extra = {**extra, "name": "intc@9000000", "props": dict(extra["props"])}
        extra["props"]["phandle"] = be32(0x8003)
        extra["props"]["reg"] = be32(0, 0x09000000, 0, 0x10000,
                                     0, 0x09010000, 0, 0x10000)
        nodes.append(extra)
        with self.assertRaisesRegex(ValueError, "exactly one"):
            qemu_gic_probe.discover_gicv2(nodes)

        nodes = fixture()
        nodes[2]["props"]["phandle"] = be32(0x8002)
        with self.assertRaisesRegex(ValueError, "duplicate FDT phandle"):
            qemu_gic_probe.discover_gicv2(nodes)

    def test_rejects_wrong_timer_ppi_type_and_parent(self):
        for offset, value in ((4, 15), (0, 0), (8, 4)):
            with self.subTest(offset=offset, value=value):
                nodes = fixture()
                struct.pack_into(">I", nodes[2]["props"]["interrupts"],
                                 offset, value)
                with self.assertRaisesRegex(ValueError, "timer PPI"):
                    qemu_gic_probe.discover_gicv2(nodes)
        nodes = fixture()
        nodes[0]["props"]["interrupt-parent"] = be32(0x8003)
        with self.assertRaisesRegex(ValueError, "interrupt-parent"):
            qemu_gic_probe.discover_gicv2(nodes)

    def test_accepts_topology_specific_timer_ppi_cpu_mask(self):
        gic = qemu_gic_probe.discover_gicv2(fixture(cpu_count=2))
        self.assertEqual(gic["timer_flags"], 0x304)

        nodes = fixture(cpu_count=2)
        struct.pack_into(">I", nodes[2]["props"]["interrupts"], 8, 0x104)
        with self.assertRaisesRegex(ValueError, "timer PPI tuples"):
            qemu_gic_probe.discover_gicv2(nodes)

    def test_rejects_missing_or_conflicting_efi_mmio_coverage(self):
        gic = qemu_gic_probe.discover_gicv2(fixture())
        with self.assertRaisesRegex(ValueError, "full MMIO descriptor coverage"):
            qemu_gic_probe.prove_gic_mmio(
                gic, {"descriptors": [], "ram": []})
        with self.assertRaisesRegex(ValueError, "overlaps RAM"):
            qemu_gic_probe.prove_gic_mmio(
                gic, {"descriptors": mmio_report()["descriptors"],
                      "ram": [(0x08010000, 0x08011000)]})
        with self.assertRaisesRegex(ValueError, "overlapping EFI descriptors"):
            qemu_gic_probe.prove_gic_mmio(
                gic, {"descriptors": [
                    {"start": 0x08000000, "end": 0x08020000, "type": 11},
                    {"start": 0x08010000, "end": 0x08021000, "type": 11}],
                    "ram": []})


if __name__ == "__main__":
    unittest.main()
