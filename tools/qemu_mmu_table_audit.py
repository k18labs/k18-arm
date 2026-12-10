#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Decode and audit the test-only EL1 translation tables through QMP."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import selectors
import socket
import struct
import subprocess
import sys
import time

PAGE = 4096
VA_BITS = 39
MAX_PA_BITS = 52
OUTPUT_ADDRESS_MASK = ((1 << MAX_PA_BITS) - 1) & -PAGE
ROOT_SYMBOL = "k18_mmu_test_result"
RESULT_MAGIC = 0x31545345544d3831
RESULT_BYTES = 256
MMU_OUTPUT_BYTES = 640
MMU_OUTPUT_MAGIC = 0x31554D38314B
MMU_OUTPUT_VERSION = 2
MMU_AUTH_RECORD_VERSION = 1
MMU_AUTH_COUNT_OFFSET = 88
MMU_AUTH_RECORDS_OFFSET = 112
MMU_AUTH_RECORD_BYTES = 16
MMU_AUTH_MAX_RECORDS = 32


def validate_virtual_range(start: int, end: int, va_bits: int = VA_BITS) -> None:
    if (not isinstance(start, int) or not isinstance(end, int) or start < 0
            or end <= start or end > (1 << va_bits) or start >= (1 << va_bits)):
        raise ValueError(f"range is outside the {va_bits}-bit TTBR0 address space")
    if start & (PAGE - 1) or end & (PAGE - 1):
        raise ValueError("virtual range is not 4 KiB aligned")


def validate_physical_range(start: int, end: int, pa_bits: int) -> None:
    if not 32 <= pa_bits <= MAX_PA_BITS:
        raise ValueError("unsupported physical address width")
    if (not isinstance(start, int) or not isinstance(end, int) or start < 0
            or end <= start or end > (1 << pa_bits) or start >= (1 << pa_bits)):
        raise ValueError(f"range exceeds selected physical address width ({pa_bits})")
    if start & (PAGE - 1) or end & (PAGE - 1):
        raise ValueError("physical range is not 4 KiB aligned")


def validate_descriptor_output_address(desc: int, pa_bits: int) -> None:
    """Reject output-address bits outside the selected PARange before masking."""
    selected_mask = ((1 << pa_bits) - 1) & -PAGE
    if desc & (OUTPUT_ADDRESS_MASK & ~selected_mask):
        raise ValueError("descriptor output address exceeds selected physical address width")


def make_page_descriptor(pa: int, *, memory_type: str, permission: str,
                         executable: bool) -> int:
    if pa < 0 or pa & (PAGE - 1):
        raise ValueError("page output address is not aligned")
    if memory_type not in ("normal", "device"):
        raise ValueError("unsupported memory type")
    if permission not in ("rw", "ro"):
        raise ValueError("unsupported permission")
    if permission == "rw" and executable:
        raise ValueError("writable/executable mapping")
    if memory_type == "device" and executable:
        raise ValueError("Device mappings cannot execute")
    desc = pa | 0b11 | (1 << 10) | (1 << 11)  # valid page, AF, nG
    if memory_type == "normal":
        desc |= 3 << 8  # Inner-shareable
    else:
        desc |= 1 << 2  # MAIR index 1: Device-nGnRnE
    if permission == "ro":
        desc |= 2 << 6  # EL1 read-only, EL0 denied
    if not executable:
        desc |= 1 << 53  # PXN
    desc |= 1 << 54  # UXN, always deny EL0 execution
    return desc


def one_page_fixture(*, leaf_descriptor: int) -> dict[int, bytes]:
    root = bytearray(PAGE)
    l2 = bytearray(PAGE)
    l3 = bytearray(PAGE)
    struct.pack_into("<Q", root, 0, 0x2000 | 0b11)
    struct.pack_into("<Q", l2, 0, 0x3000 | 0b11)
    struct.pack_into("<Q", l3, 0, leaf_descriptor)
    return {0x1000: bytes(root), 0x2000: bytes(l2), 0x3000: bytes(l3)}


def alias_fixture(*, writable_exec: bool) -> dict[int, bytes]:
    l3 = bytearray(PAGE)
    normal_exec = make_page_descriptor(0x5000, memory_type="normal",
                                       permission="ro", executable=True)
    normal_rw = make_page_descriptor(0x5000, memory_type="normal",
                                     permission="rw", executable=False)
    struct.pack_into("<QQ", l3, 0,
                     normal_exec if writable_exec else normal_rw,
                     normal_rw if writable_exec else normal_exec)
    pages = one_page_fixture(leaf_descriptor=normal_exec)
    pages[0x3000] = bytes(l3)
    return pages


def _page(memory: dict[int, bytes], address: int) -> bytes:
    if address & (PAGE - 1):
        raise ValueError("table page address is not aligned")
    content = memory.get(address)
    if content is None or len(content) != PAGE:
        raise ValueError(f"unreadable table page at 0x{address:x}")
    return content


def decode_page_tables(memory: dict[int, bytes], root_pa: int, *, pa_bits: int = 40) -> list[dict]:
    """Walk strict 4 KiB L0/L1/L2 tables and decode every L3 page leaf."""
    if root_pa & (PAGE - 1):
        raise ValueError("root table address must be 4 KiB aligned")
    validate_physical_range(root_pa, root_pa + PAGE, pa_bits)
    root = _page(memory, root_pa)
    mappings: list[dict] = []
    physical_permissions: dict[int, tuple[str, bool, str]] = {}
    table_addresses = {root_pa}
    for root_index in range(512):
        root_entry, = struct.unpack_from("<Q", root, root_index * 8)
        if root_entry == 0:
            continue
        if root_entry & 0b11 != 0b11:
            raise ValueError("unknown descriptor at root level")
        validate_descriptor_output_address(root_entry, pa_bits)
        l2_pa = root_entry & (((1 << pa_bits) - 1) & -PAGE)
        validate_physical_range(l2_pa, l2_pa + PAGE, pa_bits)
        if l2_pa in table_addresses:
            raise ValueError("translation table page is aliased")
        table_addresses.add(l2_pa)
        l2 = _page(memory, l2_pa)
        for l2_index in range(512):
            l2_entry, = struct.unpack_from("<Q", l2, l2_index * 8)
            if l2_entry == 0:
                continue
            if l2_entry & 0b11 != 0b11:
                raise ValueError("unknown or block descriptor at level 2")
            validate_descriptor_output_address(l2_entry, pa_bits)
            l3_pa = l2_entry & (((1 << pa_bits) - 1) & -PAGE)
            validate_physical_range(l3_pa, l3_pa + PAGE, pa_bits)
            if l3_pa in table_addresses:
                raise ValueError("translation table page is aliased")
            table_addresses.add(l3_pa)
            l3 = _page(memory, l3_pa)
            for l3_index in range(512):
                desc, = struct.unpack_from("<Q", l3, l3_index * 8)
                if desc == 0:
                    continue
                if desc & 0b11 != 0b11:
                    raise ValueError("unknown leaf descriptor")
                validate_descriptor_output_address(desc, pa_bits)
                pa = desc & (((1 << pa_bits) - 1) & -PAGE)
                validate_physical_range(pa, pa + PAGE, pa_bits)
                attr_index = (desc >> 2) & 7
                if attr_index not in (0, 1):
                    raise ValueError("unsupported AttrIndx in leaf descriptor")
                if not (desc & (1 << 10)):
                    raise ValueError("valid leaf descriptor lacks access flag")
                ap = (desc >> 6) & 3
                if ap not in (0, 2):
                    raise ValueError("EL0 access is not disabled")
                permission = "ro" if ap == 2 else "rw"
                executable = not bool(desc & (1 << 53))
                if not (desc & (1 << 54)):
                    raise ValueError("EL0 execute is not disabled")
                memory_type = "normal" if attr_index == 0 else "device"
                shareability = (desc >> 8) & 3
                if memory_type == "normal" and shareability != 3:
                    raise ValueError("Normal page is not inner-shareable")
                if memory_type == "device" and executable:
                    raise ValueError("Device page is executable")
                if permission == "rw" and executable:
                    raise ValueError("writable/executable alias")
                if executable and permission != "ro":
                    raise ValueError("executable leaf must be read-only")
                va = (root_index << 30) | (l2_index << 21) | (l3_index << 12)
                validate_virtual_range(va, va + PAGE)
                semantic = (permission, executable, memory_type)
                previous = physical_permissions.get(pa)
                if previous is not None:
                    old_permission, old_exec, old_type = previous
                    if ((old_permission == "rw" and executable)
                            or (permission == "rw" and old_exec)):
                        raise ValueError("writable/executable alias")
                    if old_type != memory_type:
                        raise ValueError("physical page has conflicting memory types")
                physical_permissions[pa] = semantic
                mappings.append({"va": va, "pa": pa, "memory_type": memory_type,
                                 "permission": permission, "executable": executable})
    mappings.sort(key=lambda item: item["va"])
    return mappings


def compare_mapping_sets(expected: list[dict], actual: list[dict]) -> list[dict]:
    key = lambda item: (item["va"], item["pa"], item["memory_type"],
                        item["permission"], item["executable"])
    expected_sorted = sorted(expected, key=key)
    actual_sorted = sorted(actual, key=key)
    if expected_sorted != actual_sorted:
        raise ValueError("independent and guest mapping sets differ")
    return actual_sorted


def decode_result(data: bytes) -> dict:
    if len(data) != RESULT_BYTES:
        raise ValueError("MMU result record has the wrong size")
    magic, = struct.unpack_from("<Q", data, 0)
    version, status, fixtures, failure_stage = struct.unpack_from("<4I", data, 8)
    if magic != RESULT_MAGIC or version != 1:
        raise ValueError("MMU result magic/version mismatch")
    names = ("root_pa", "tcr", "mair", "boot_info", "map_address", "map_bytes",
             "platform_out", "memory_state", "uart_base", "uart_bytes", "ram_start",
             "ram_end", "stack_base", "stack_bytes", "exception_stack_base",
             "exception_stack_bytes", "kernel_base", "kernel_bytes", "live_fdt_address",
             "live_fdt_bytes")
    values = struct.unpack_from("<20Q", data, 24)
    result = dict(zip(names, values))
    pa_bits, parange, table_count, mapping_count = struct.unpack_from("<4I", data, 184)
    result.update(magic=magic, version=version, status=status, fixtures=fixtures,
                  failure_stage=failure_stage,
                  live_status=failure_stage if status == 1 else None,
                  pa_bits=pa_bits, parange=parange,
                  table_count=table_count, mapping_count=mapping_count)
    result["sctlr"], = struct.unpack_from("<Q", data, 200)
    result["output_address"], = struct.unpack_from("<Q", data, 208)
    result["snapshot_address"], = struct.unpack_from("<Q", data, 216)
    result["snapshot_count"], = struct.unpack_from("<I", data, 224)
    result["probe_status"], = struct.unpack_from("<I", data, 232)
    result["probe_actual"], result["probe_expected"] = struct.unpack_from("<QQ", data, 240)
    return result


def decode_authorized_mmio(data: bytes) -> list[tuple[int, int]]:
    """Decode the MMU builder's versioned, post-validation virtio authorization list."""
    if len(data) != MMU_OUTPUT_BYTES:
        raise ValueError("MMU output record has the wrong size")
    magic, version, status = struct.unpack_from("<QII", data)
    if magic != MMU_OUTPUT_MAGIC or version != MMU_OUTPUT_VERSION or status != 0:
        raise ValueError("MMU output magic/version/status mismatch")
    count, record_version = struct.unpack_from("<II", data, MMU_AUTH_COUNT_OFFSET)
    if record_version != MMU_AUTH_RECORD_VERSION:
        raise ValueError("MMU authorization record version mismatch")
    if count > MMU_AUTH_MAX_RECORDS:
        raise ValueError("MMU authorization count exceeds capacity")
    records = []
    intervals = []
    for index in range(count):
        base, size = struct.unpack_from("<QQ", data,
                                        MMU_AUTH_RECORDS_OFFSET + index * MMU_AUTH_RECORD_BYTES)
        round_pages(base, size)  # Keep the same wrap and page-range validation.
        records.append((base, size))
        intervals.append((base, base + size))
    intervals.sort()
    for previous, current in zip(intervals, intervals[1:]):
        if current[0] < previous[1]:
            raise ValueError("MMU authorization ranges overlap")
    unused = data[MMU_AUTH_RECORDS_OFFSET + count * MMU_AUTH_RECORD_BYTES:]
    if any(unused):
        raise ValueError("MMU output contains noncanonical authorization padding")
    return records


def synthetic_map() -> bytes:
    """Independent encoding of the RAM + UART + virtio descriptor fixture."""
    rows = ((7, 0x40000000, 65536), (11, 0x09000000, 1), (11, 0x0B000000, 1))
    data = bytearray(120)
    for index, (kind, start, pages) in enumerate(rows):
        struct.pack_into("<I", data, index * 40, kind)
        struct.pack_into("<Q", data, index * 40 + 8, start)
        struct.pack_into("<Q", data, index * 40 + 24, pages)
    return bytes(data)


def round_pages(start: int, size: int) -> tuple[int, int]:
    if start < 0 or size <= 0 or size > (1 << 64) - 1 - start:
        raise ValueError("invalid mapping range arithmetic")
    lo = start & -PAGE
    end = start + size
    if end > (1 << 64) - PAGE:
        raise ValueError("mapping range rounding overflows")
    hi = (end + PAGE - 1) & -PAGE
    validate_virtual_range(lo, hi)
    return lo, hi


def read_elf_loads(path: Path, kernel_base: int) -> list[tuple[int, int, str, bool]]:
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("kernel must be a little-endian ELF64 image")
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize != 56 or not phnum or phoff + phentsize * phnum > len(data):
        raise ValueError("kernel program-header table is malformed")
    loads = []
    min_vaddr = None
    for index in range(phnum):
        typ, flags, _offset, vaddr, _paddr, _filesz, memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * phentsize)
        if typ == 1 and memsz:
            min_vaddr = vaddr if min_vaddr is None else min(min_vaddr, vaddr)
            loads.append((vaddr, memsz, flags))
    if min_vaddr is None:
        raise ValueError("kernel ELF has no PT_LOAD segments")
    result = []
    for vaddr, memsz, flags in loads:
        if flags & 3 == 3:
            raise ValueError("kernel ELF contains a writable/executable PT_LOAD")
        start = kernel_base + (vaddr - min_vaddr)
        lo, hi = round_pages(start, memsz)
        executable = bool(flags & 1)
        permission = "rw" if flags & 2 else "ro"
        if executable and permission == "rw":
            raise ValueError("kernel PT_LOAD is writable and executable")
        result.append((lo, hi, permission, executable))
    return result


def expected_mappings(extents: list[tuple[int, int]], result: dict,
                       kernel: Path, boot_info: bytes, platform: bytes,
                       authorized_virtio: list[tuple[int, int]] = ()) -> list[dict]:
    expected: dict[int, dict] = {}

    def put(start: int, end: int, memory_type: str, permission: str,
            executable: bool, *, allow_refine=False):
        validate_virtual_range(start, end)
        for va in range(start, end, PAGE):
            previous = expected.get(va)
            current = {"va": va, "pa": va, "memory_type": memory_type,
                       "permission": permission, "executable": executable}
            if previous is not None and previous != current:
                if not allow_refine or (previous["permission"], previous["executable"],
                                        previous["memory_type"]) != ("rw", False, "normal"):
                    raise ValueError(f"independent expected-map overlap at 0x{va:x}")
            expected[va] = current

    for lo, hi in extents:
        put(lo, hi, "normal", "rw", False)
    for lo, hi, permission, executable in read_elf_loads(
            kernel, result["kernel_base"]):
        put(lo, hi, "normal", permission, executable, allow_refine=True)
    for base, size in ((result["stack_base"], result["stack_bytes"]),
                       (result["exception_stack_base"], result["exception_stack_bytes"])):
        lo, hi = round_pages(base, size)
        put(lo, hi, "normal", "rw", False, allow_refine=True)

    boot_info_address, = struct.unpack_from("<Q", boot_info, 16)
    map_bytes, = struct.unpack_from("<Q", boot_info, 24)
    fdt_address, fdt_bytes = struct.unpack_from("<QQ", boot_info, 48)
    for base, size in ((result["boot_info"], 128), (boot_info_address, map_bytes),
                       (fdt_address, fdt_bytes)):
        lo, hi = round_pages(base, size)
        put(lo, hi, "normal", "ro", False, allow_refine=True)

    uart_base, uart_bytes = struct.unpack_from("<QQ", platform, 24)
    lo, hi = round_pages(uart_base, uart_bytes)
    put(lo, hi, "device", "rw", False)
    for base, size in authorized_virtio:
        lo, hi = round_pages(base, size)
        put(lo, hi, "device", "rw", False)
    return sorted(expected.values(), key=lambda item: item["va"])


def collect_table_pages(read_page, root_pa: int, *, pa_bits: int,
                        max_pages: int = 512) -> dict[int, bytes]:
    pages: dict[int, bytes] = {}
    pending = [(root_pa, 1)]
    while pending:
        address, level = pending.pop()
        if address in pages:
            continue
        if len(pages) >= max_pages:
            raise ValueError("translation table page count exceeds fixed capacity")
        if address & (PAGE - 1) or address >= (1 << pa_bits):
            raise ValueError("invalid translation table output address")
        blob = read_page(address)
        if len(blob) != PAGE:
            raise ValueError("QMP returned a short translation table page")
        pages[address] = blob
        if level == 3:
            continue
        for offset in range(0, PAGE, 8):
            desc, = struct.unpack_from("<Q", blob, offset)
            if not desc:
                continue
            if desc & 3 != 3:
                raise ValueError(f"invalid architectural L{level} table descriptor")
            validate_descriptor_output_address(desc, pa_bits)
            child = desc & (((1 << pa_bits) - 1) & -PAGE)
            pending.append((child, level + 1))
    return pages


def _read_physical(qmp, directory: Path, address: int, size: int, filename: str) -> bytes:
    if (size <= 0 or size > 1_048_576 or address < 0x40000000
            or address > 0x50000000 - size):
        raise RuntimeError(f"QMP physical read is outside bounded guest RAM: "
                           f"0x{address:x}+0x{size:x}")
    output = directory / filename
    output.unlink(missing_ok=True)
    response = qmp.command("human-monitor-command", **{
        "command-line": f"pmemsave 0x{address:x} {size} {filename}"
    })
    if response or not output.exists() or output.stat().st_size != size:
        raise RuntimeError(f"QMP failed to copy {size} bytes at 0x{address:x}")
    return output.read_bytes()


def _result_address(qmp, deadline: float) -> int | None:
    registers = qmp.command("human-monitor-command", **{"command-line": "info registers"})
    match = re.search(r"\bX29=([0-9a-fA-F]{16})\b", registers)
    if not match:
        return None
    address = int(match.group(1), 16)
    return address if 0x40000000 <= address <= 0x50000000 - RESULT_BYTES else None


def _verify_tcr(result: dict) -> None:
    selected_ips = 5 if result["parange"] == 6 else result["parange"]
    expected = 25 | 0x100 | 0x400 | 0x3000 | 0x800000 | (selected_ips << 32)
    if result["tcr"] != expected:
        raise ValueError(f"TCR fields differ: got 0x{result['tcr']:x}, expected 0x{expected:x}")
    if result["mair"] != 0x00FF:
        raise ValueError(f"MAIR differs: got 0x{result['mair']:x}")
    if result["sctlr"] & 0x1005:
        raise ValueError("MMU or caches became enabled during Task 5 table construction")
    if result["pa_bits"] < 32 or result["pa_bits"] > 48:
        raise ValueError(f"unsupported selected PA width {result['pa_bits']}")


def audit_guest(qmp, directory: Path, result: dict, result_address: int,
                kernel: Path, expected_live_status: int = 3) -> dict:
    import qemu_memory_smoke as memory
    import qemu_mmio_map_probe
    import qemu_platform_smoke as platform
    import qemu_mmu_smoke as mmu

    layout = __import__("check_kernel_elf").check_kernel_elf(kernel)
    symbol = platform.elf_symbol(kernel, "k18_mmu_test_result")
    boot_info = _read_physical(qmp, directory, result["boot_info"], 128, "mmu-boot-info.bin")
    boot_kernel_base, boot_kernel_bytes = struct.unpack_from("<QQ", boot_info, 64)
    symbol_address = result["kernel_base"] + symbol - layout.load_min_vaddr
    if result_address != symbol_address:
        raise RuntimeError("QMP result pointer does not match the loaded ELF symbol: "
                           f"record=0x{result_address:x} expected=0x{symbol_address:x} "
                           f"base=0x{result['kernel_base']:x} symbol=0x{symbol:x} "
                           f"load_min=0x{layout.load_min_vaddr:x} "
                           f"boot_kernel=0x{boot_kernel_base:x}+0x{boot_kernel_bytes:x}")
    if result["status"] != 1 or result["fixtures"] != 12:
        raise RuntimeError(f"MMU guest failed at stage {result['failure_stage']}: "
                           f"status={result['status']} fixtures={result['fixtures']} "
                           f"probe={result['probe_status']} actual=0x{result['probe_actual']:x} "
                           f"expected=0x{result['probe_expected']:x}")
    live_profile = mmu.validate_live_fdt_expectation(
        result["live_status"], result["live_fdt_address"], result["live_fdt_bytes"],
        expected_live_status)
    _verify_tcr(result)

    (map_address, map_bytes, stride) = struct.unpack_from("<QQQ", boot_info, 16)
    fdt_address, fdt_bytes = struct.unpack_from("<QQ", boot_info, 48)
    if (map_address, map_bytes) != (result["map_address"], result["map_bytes"]):
        raise RuntimeError("synthetic EFI map pointers differ from boot-info")
    map_blob = _read_physical(qmp, directory, map_address, map_bytes, "mmu-map.bin")
    if map_blob != synthetic_map():
        raise RuntimeError("QMP EFI map differs from independent synthetic fixture encoding")
    fdt = _read_physical(qmp, directory, fdt_address, fdt_bytes, "mmu-fdt.bin")
    platform_blob = _read_physical(qmp, directory, result["platform_out"], 1824,
                                   "mmu-platform.bin")
    output_blob = _read_physical(qmp, directory, result["output_address"], MMU_OUTPUT_BYTES,
                                 "mmu-output.bin")
    output_magic, = struct.unpack_from("<Q", output_blob)
    output_version, output_status = struct.unpack_from("<II", output_blob, 8)
    if output_magic != MMU_OUTPUT_MAGIC or output_version != MMU_OUTPUT_VERSION or output_status != 0:
        raise RuntimeError("MMU output record is invalid")
    authorized_virtio = decode_authorized_mmio(output_blob)
    root_pa, tcr, mair = struct.unpack_from("<QQQ", output_blob, 16)
    if (root_pa, tcr, mair) != (result["root_pa"], result["tcr"], result["mair"]):
        raise RuntimeError("guest result and MMU output record disagree")
    table_count, mapping_count = struct.unpack_from("<II", output_blob, 48)
    allowed_ptr, = struct.unpack_from("<Q", output_blob, 96)
    allowed_count, = struct.unpack_from("<I", output_blob, 104)
    if (table_count != result["table_count"] or mapping_count != result["mapping_count"]
            or allowed_ptr != result["snapshot_address"]
            or allowed_count != result["snapshot_count"]):
        raise RuntimeError("guest result and MMU audit metadata disagree")
    if allowed_count != result["snapshot_count"] or not 0 < allowed_count <= 512:
        raise RuntimeError("invalid baseline extent snapshot count")
    extent_blob = _read_physical(qmp, directory, allowed_ptr, allowed_count * 16,
                                 "mmu-allowed-extents.bin")
    actual_extents = [struct.unpack_from("<QQ", extent_blob, i * 16)
                      for i in range(allowed_count)]
    exclusion_fields = [
        ("boot-info", result["boot_info"], 128),
        ("map", map_address, map_bytes),
        ("FDT", fdt_address, fdt_bytes),
        ("kernel", result["kernel_base"], result["kernel_bytes"]),
        ("kernel stack", result["stack_base"], result["stack_bytes"]),
        ("exception stack", result["exception_stack_base"], result["exception_stack_bytes"]),
        ("platform record", result["platform_out"], 1824),
        ("memory state", result["memory_state"], 20544),
    ]
    for name, base, size in exclusion_fields:
        if size and (base < 0 or base > (1 << 64) - 1 - size):
            raise RuntimeError(f"invalid {name} exclusion base=0x{base:x} size=0x{size:x}")
    exclusions = [(base, base + size) for _name, base, size in exclusion_fields if size]
    try:
        expected_extents = memory.usable_extents(map_blob, stride, exclusions)
    except ValueError as error:
        detail = ", ".join(f"{name}=0x{base:x}+0x{size:x}"
                            for name, base, size in exclusion_fields)
        raise RuntimeError(f"host extent model rejected exclusions ({detail}): {error}") from error
    if actual_extents != expected_extents:
        raise RuntimeError("MMU builder’s baseline extents differ from independent host model")

    descriptor_rows = memory.checked_map(map_blob, stride)
    report = {
        "descriptors": [{"type": kind, "start": start, "end": end}
                        for kind, start, end in descriptor_rows],
        "ram": [(start, end) for kind, start, end in descriptor_rows
                if kind in qemu_mmio_map_probe.EFI_RAM_TYPES],
    }
    discovered = platform.decode_platform_fdt(fdt)
    if ("pl011", 0x09000000, 0x1000) not in discovered:
        raise RuntimeError("independent FDT decoder did not find the expected PL011")
    discovered_virtio = [(base, size) for kind, base, size in discovered
                         if kind == "virtio-mmio"]
    if ("virtio-mmio", 0x0B000000, 0x200) not in discovered:
        raise RuntimeError("independent FDT decoder did not find the alternate virtio fixture")
    if not discovered_virtio:
        raise RuntimeError("independent FDT decoder did not find the expected virtio fixture")
    if authorized_virtio != discovered_virtio:
        raise RuntimeError("MMU authorization list differs from FDT virtio candidates")
    qemu_mmio_map_probe.prove_coverage(
        [(kind, base, size) for kind, base, size in discovered], report)

    table_pages = collect_table_pages(
        lambda address: _read_physical(qmp, directory, address, PAGE,
                                      f"table-{address:x}.bin"),
        result["root_pa"], pa_bits=result["pa_bits"])
    if len(table_pages) != result["table_count"]:
        raise RuntimeError(f"QMP table walk found {len(table_pages)} pages, guest reports "
                           f"{result['table_count']}")
    actual_mappings = decode_page_tables(table_pages, result["root_pa"],
                                         pa_bits=result["pa_bits"])
    if len(actual_mappings) != result["mapping_count"]:
        raise RuntimeError(f"QMP leaf count {len(actual_mappings)} differs from guest "
                           f"mapping count {result['mapping_count']}")
    expected = expected_mappings(expected_extents, result, kernel, boot_info, platform_blob,
                                 authorized_virtio)
    compare_mapping_sets(expected, actual_mappings)
    mapping_vas = {item["va"] for item in actual_mappings}
    for guard_base in (0x7FF0000000, 0x7FF1000000):
        if guard_base in mapping_vas:
            raise RuntimeError(f"reserved unmapped guard window is mapped at 0x{guard_base:x}")
    for base, _size in authorized_virtio:
        if base not in mapping_vas:
            raise RuntimeError(f"authorized virtio window is not mapped at 0x{base:x}")
    return {"table_pages": len(table_pages), "leaves": len(actual_mappings),
            "extents": expected_extents, "uart": (0x09000000, 0x1000),
            "virtio_authorized": authorized_virtio, "guard_holes": 2,
            "live_profile": live_profile}


def boot(args) -> dict:
    import qemu_asm_smoke as harness
    import qemu_platform_smoke as platform

    markers = platform.BOOT_MARKERS
    deadline = time.monotonic() + args.timeout
    output = bytearray()
    seen = 0
    connection = None
    qmp = None
    with platform.qemu_session(args) as (process, directory):
        with harness.selectors.DefaultSelector() as selector:
            selector.register(process.stdout, harness.selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before the MMU result")
                ready = selector.select(min(0.05, deadline - time.monotonic()))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before the MMU result")
                    output.extend(chunk)
                    if len(output) > harness.OUTPUT_LIMIT:
                        raise RuntimeError("QEMU serial output limit exceeded")
                    lines = harness.TERMINAL_ESCAPE.sub(b"", output).splitlines()
                    while seen < len(markers) and markers[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in markers[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(markers):
                    continue
                if qmp is None:
                    connection = socket.socket(socket.AF_UNIX)
                    connection.settimeout(max(0.01, deadline - time.monotonic()))
                    try:
                        connection.connect(str(directory / "qmp.sock"))
                    except OSError:
                        connection.close()
                        connection = None
                        continue
                    qmp = platform.QMP(connection, deadline)
                address = _result_address(qmp, deadline)
                if address is None:
                    time.sleep(0.05)
                    continue
                try:
                    blob = _read_physical(qmp, directory, address, RESULT_BYTES,
                                          "mmu-test-result.bin")
                    result = decode_result(blob)
                except (RuntimeError, ValueError):
                    time.sleep(0.05)
                    continue
                if result["status"] == 0:
                    time.sleep(0.05)
                    continue
                evidence = audit_guest(qmp, directory, result, address, args.kernel,
                                       args.expect_live_status)
                if connection:
                    connection.close()
                print(f"QMP translation tables: PASS; leaves={evidence['leaves']}; "
                      f"table_pages={evidence['table_pages']}; "
                      f"guard_holes={evidence['guard_holes']}; "
                      f"virtio_authorized={len(evidence['virtio_authorized'])}; "
                      f"live_firmware={evidence['live_profile']}")
                return result
    if connection:
        connection.close()
    tail = harness.TERMINAL_ESCAPE.sub(b"", output)[-1600:].decode("utf-8", errors="replace")
    raise RuntimeError(f"QEMU timed out before the MMU result; markers={seen}/{len(markers)}; "
                       f"serial_tail={tail!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3,
                        help="require validated DTB status 0 or strict FDT_MISSING status 3")
    parser.add_argument("--timeout", type=float, default=40)
    args = parser.parse_args()
    try:
        boot(args)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"qemu_mmu_table_audit: {error}\n")


if __name__ == "__main__":
    main()
