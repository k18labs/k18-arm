#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Enable the Task 5 translation regime and audit MMU permission faults."""

from __future__ import annotations

import struct
import argparse
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import sys
import time

PAGE = 4096
VA_LIMIT = 1 << 39
TEST_RESULT_MAGIC = 0x0031554D4D38314B
TEST_RESULT_BYTES = 320
ROOT = Path(__file__).resolve().parents[1]
BOOT_INFO_MAGIC = 0x31544F4F4238314B
FAULT_MAGIC = 0x544C55414638314B  # K18FAULT
FAULT_RECORD_BYTES = 48
VECTOR_CURRENT_EL_SPX_SYNC = 4
EC_INST_ABORT_CURRENT_EL = 0x21
EC_DATA_ABORT_CURRENT_EL = 0x25
DFSC_TRANSLATION_L3 = 0x07
DFSC_PERMISSION_L3 = 0x0F
KERNEL_GUARD_VA = 0x7FF0000000
EXCEPTION_GUARD_VA = 0x7FF1000000


def validate_live_fdt_expectation(status: int | None, address: int, size: int,
                                  expected_status: int = 3) -> str:
    """Require the exact selected firmware profile, without accepting fallbacks."""
    if expected_status not in (0, 3):
        raise ValueError("expected live status must be 0 (DTB) or 3 (FDT_MISSING)")
    if status != expected_status:
        raise RuntimeError(f"live platform status {status} differs from expected "
                           f"{expected_status}")
    if expected_status == 3:
        if address or size:
            raise RuntimeError("FDT_MISSING profile unexpectedly supplied a DTB")
        return "FDT_MISSING (strict rejection)"
    if (address == 0 or size < 40 or size > 256 * 1024
            or address % PAGE or address >= (1 << 64) - size):
        raise RuntimeError("live DTB profile has an invalid bounded address or size")
    return "validated live DTB"


def decode_test_result(data: bytes) -> dict:
    """Decode Task 6's private QMP result record without extending Task 5 ABI."""
    if len(data) != TEST_RESULT_BYTES:
        raise ValueError("MMU test result size must be exactly 320 bytes")
    magic, version, status, case, stage = struct.unpack_from("<Q4I", data)
    if magic != TEST_RESULT_MAGIC or version != 1:
        raise ValueError("MMU test result magic/version mismatch")
    names = (
        "root_pa", "tcr", "mair", "boot_info", "map_address", "map_bytes",
        "platform_out", "memory_state", "uart_base", "uart_bytes", "kernel_base",
        "kernel_bytes", "kernel_stack_base", "kernel_stack_bytes",
        "exception_stack_base", "exception_stack_bytes", "kernel_alias_base",
        "kernel_alias_top", "exception_alias_base", "exception_alias_top",
    )
    values = struct.unpack_from("<20Q", data, 24)
    result = dict(zip(names, values))
    (result["pa_bits"], result["parange"], result["baseline_table_count"],
     result["baseline_leaf_count"]) = struct.unpack_from("<4I", data, 184)
    control_names = (
        "sctlr", "ttbr0", "active_tcr", "active_mair", "current_el",
        "active_sp", "fault_record_address", "expected_elr", "expected_far",
    )
    result.update(zip(control_names, struct.unpack_from("<9Q", data, 200)))
    result["daif"], = struct.unpack_from("<Q", data, 272)
    result["live_status"], = struct.unpack_from("<I", data, 280)
    result["live_fdt_address"], = struct.unpack_from("<Q", data, 288)
    result["live_fdt_bytes"], = struct.unpack_from("<Q", data, 296)
    result.update(magic=magic, version=version, status=status, case=case, stage=stage)
    return result


def stack_alias_layout(kernel_guard: int, exception_guard: int,
                       kernel_base: int, kernel_bytes: int,
                       exception_base: int, exception_bytes: int) -> dict:
    """Return fixed aliases and one unmapped 4 KiB guard on each side."""
    values = (kernel_guard, exception_guard, kernel_base, kernel_bytes,
              exception_base, exception_bytes)
    if any(not isinstance(value, int) or value < 0 for value in values):
        raise ValueError("stack alias fields must be nonnegative integers")
    if (kernel_guard % PAGE or exception_guard % PAGE or kernel_base % PAGE
            or exception_base % PAGE or kernel_bytes <= 0 or exception_bytes <= 0
            or kernel_bytes % PAGE or exception_bytes % PAGE):
        raise ValueError("stack alias pages must be nonempty and page aligned")
    kernel_start = kernel_guard + PAGE
    kernel_end = kernel_start + kernel_bytes
    exception_start = exception_guard + PAGE
    exception_end = exception_start + exception_bytes
    ranges = ((kernel_guard, kernel_end + PAGE),
              (exception_guard, exception_end + PAGE))
    if (kernel_end + PAGE > VA_LIMIT or exception_end + PAGE > VA_LIMIT
            or not (kernel_end + PAGE <= exception_guard
                    or exception_end + PAGE <= kernel_guard)):
        raise ValueError("stack aliases overlap or exceed 39-bit TTBR0")
    if kernel_base + kernel_bytes > 1 << 64 or exception_base + exception_bytes > 1 << 64:
        raise ValueError("physical stack range overflows")
    return {
        "kernel_alias": (kernel_start, kernel_end),
        "exception_alias": (exception_start, exception_end),
        "kernel_alias_top": kernel_end,
        "exception_alias_top": exception_end,
        "kernel_physical": (kernel_base, kernel_base + kernel_bytes),
        "exception_physical": (exception_base, exception_base + exception_bytes),
        "guards": [(kernel_guard, kernel_guard + PAGE),
                   (kernel_end, kernel_end + PAGE),
                   (exception_guard, exception_guard + PAGE),
                   (exception_end, exception_end + PAGE)],
    }


def decode_fault_record(data: bytes) -> dict:
    if len(data) != FAULT_RECORD_BYTES:
        raise ValueError("fault record size must be exactly 48 bytes")
    magic, vector, esr, elr, far, spsr = struct.unpack("<6Q", data)
    if magic != FAULT_MAGIC:
        raise ValueError("terminal fault record is missing or incomplete")
    if vector >= 16:
        raise ValueError("terminal fault record has an invalid vector")
    ec = (esr >> 26) & 0x3F
    return {"magic": magic, "vector": vector, "esr": esr, "esr_ec": ec,
            "dfsc": esr & 0x3F, "write": bool((esr >> 6) & 1),
            "elr": elr, "far": far, "spsr": spsr}


def validate_fault_case(data: bytes, case: dict) -> dict:
    record = decode_fault_record(data)
    if record["vector"] != case["vector"]:
        raise ValueError(f"wrong exception vector for {case['name']}")
    if record["esr_ec"] != case["ec"] or record["dfsc"] != case["dfsc"]:
        raise ValueError(f"wrong abort syndrome for {case['name']}")
    if record["esr_ec"] == EC_DATA_ABORT_CURRENT_EL:
        if record["write"] != case["write"]:
            raise ValueError(f"wrong write direction for {case['name']}")
    if record["far"] != case["far"]:
        raise ValueError(f"wrong fault address for {case['name']}: "
                         f"expected 0x{case['far']:x}, got 0x{record['far']:x}")
    if record["elr"] != case["elr"]:
        raise ValueError(f"wrong faulting instruction for {case['name']}: "
                         f"expected 0x{case['elr']:x}, got 0x{record['elr']:x}")
    if record["spsr"] & 0x3CF != 0x3C5:
        raise ValueError(f"fault did not arrive masked at EL1h for {case['name']}")
    return dict(case, record=record)


def fault_cases() -> list[dict]:
    """Compile-time test cases; each gets a separate QEMU boot."""
    return [
        {"name": "write_text", "mode": 1, "kind": "data_write_rx",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_PERMISSION_L3, "write": True},
        {"name": "write_rodata", "mode": 2, "kind": "data_write_ro",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_PERMISSION_L3, "write": True},
        {"name": "execute_data", "mode": 3, "kind": "instruction_execute_xn",
         "vector": 4, "ec": EC_INST_ABORT_CURRENT_EL,
         "dfsc": DFSC_PERMISSION_L3, "write": False},
        {"name": "kernel_guard_low", "mode": 4, "kind": "guard_translation",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_TRANSLATION_L3, "write": True},
        {"name": "kernel_guard_high", "mode": 5, "kind": "guard_translation",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_TRANSLATION_L3, "write": True},
        {"name": "exception_guard_low", "mode": 6, "kind": "guard_translation",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_TRANSLATION_L3, "write": True},
        {"name": "exception_guard_high", "mode": 7, "kind": "guard_translation",
         "vector": 4, "ec": EC_DATA_ABORT_CURRENT_EL,
         "dfsc": DFSC_TRANSLATION_L3, "write": True},
    ]


def require_terminal_record(serial: bytes, record: bytes | None, case: dict,
                            *, timed_out: bool = False) -> dict:
    if timed_out:
        raise RuntimeError(f"timed out before expected fault: {case['name']}")
    if record is None:
        raise RuntimeError(f"expected terminal fault record for {case['name']}")
    try:
        parsed = validate_fault_case(record, case)
    except ValueError as error:
        raise RuntimeError(f"expected terminal fault record for {case['name']}: {error}") from error
    marker = b"K18 ARM terminal fault"
    if marker not in serial:
        raise RuntimeError(f"expected terminal fault record for {case['name']}")
    if b"K18 ARM MMU continuation" in serial:
        raise RuntimeError(f"fault case reached normal continuation: {case['name']}")
    if serial.count(marker) != 1:
        raise RuntimeError(f"fault case did not halt on the first record: {case['name']}")
    return parsed


def audit_stack_alias_mappings(mappings: list[dict], result: dict) -> dict:
    """Check each exact stack alias leaf and all four adjacent guard pages."""
    by_va = {entry["va"]: entry for entry in mappings}
    expected = []
    for prefix, physical, size in (
        ("kernel", result["kernel_stack_base"], result["kernel_stack_bytes"]),
        ("exception", result["exception_stack_base"], result["exception_stack_bytes"]),
    ):
        alias = result[f"{prefix}_alias_base"]
        top = result[f"{prefix}_alias_top"]
        if (size <= 0 or size % PAGE or alias % PAGE or top != alias + size
                or physical % PAGE):
            raise ValueError(f"{prefix} alias metadata is inconsistent")
        for offset in range(0, size, PAGE):
            va = alias + offset
            entry = by_va.get(va)
            want = {"va": va, "pa": physical + offset,
                    "memory_type": "normal", "permission": "rw",
                    "executable": False}
            if entry != want:
                raise ValueError(f"{prefix} alias leaf differs at 0x{va:x}: {entry!r}")
            expected.append(want)
    guards = (
        (KERNEL_GUARD_VA, KERNEL_GUARD_VA + PAGE),
        (result["kernel_alias_top"], result["kernel_alias_top"] + PAGE),
        (EXCEPTION_GUARD_VA, EXCEPTION_GUARD_VA + PAGE),
        (result["exception_alias_top"], result["exception_alias_top"] + PAGE),
    )
    for start, end in guards:
        if any(page in by_va for page in range(start, end, PAGE)):
            raise ValueError(f"stack guard unexpectedly mapped at 0x{start:x}")
    return {"alias_leaves": len(expected), "guard_pages": len(guards)}


def _registers_from_text(response: str, cpu_index: int = 0) -> dict[str, int]:
    """Parse one CPU block from HMP output, defaulting to the boot CPU."""
    headers = list(re.finditer(r"(?m)^\s*CPU\s*#\s*(\d+)\s*:?\s*$", response))
    if headers:
        selected = next((index for index, match in enumerate(headers)
                         if int(match.group(1)) == cpu_index), None)
        if selected is None:
            raise RuntimeError(f"QEMU register output has no CPU#{cpu_index} block")
        start = headers[selected].end()
        end = headers[selected + 1].start() if selected + 1 < len(headers) else len(response)
        response = response[start:end]
    values = {name: int(value, 16) for name, value in re.findall(
        r"\b(PC|X19|X29|SP|X30|PSTATE)=([0-9a-fA-F]{16})", response)}
    return values


def _registers(qmp, cpu_index: int = 0) -> tuple[dict[str, int], str]:
    # Request the boot CPU explicitly. Some QEMU builds still return all CPU
    # blocks for `info registers`; parse the requested block if so.
    response = qmp.command("human-monitor-command", **{
        "command-line": "info registers", "cpu-index": cpu_index,
    })
    if not isinstance(response, str):
        raise RuntimeError("QEMU register output is not text")
    values = _registers_from_text(response, cpu_index)
    return values, response


def _efi_image_range(qmp, directory: Path, registers: dict[str, int]) -> tuple[int, int] | None:
    """Read the loader context's recorded EFI ImageBase/ImageSize pair."""
    context = registers.get("X19")
    if context is None:
        return None
    try:
        image = qmp.read_physical(directory, context + 72, 16,
                                  "task6-efi-image-range.bin")
    except (OSError, RuntimeError):
        return None
    base, size = struct.unpack("<QQ", image)
    end = base + size
    # In the EFI handoff, x19 is the internal loader context inside this image.
    # In the kernel it is boot-info, whose +72 field is kernel size, not an EFI
    # image base; requiring the context itself to lie in the image avoids that
    # ambiguity and prevents kernel terminal PCs from matching the trap check.
    if (base < 0x40000000 or size == 0 or end <= base or end > 0x50000000
            or not base <= context < end):
        return None
    return base, end


def is_el1_efi_return_trap(registers: dict[str, int],
                           image_range: tuple[int, int] | None) -> bool:
    """Recognize the EL1 `efi_return_trap` loop in an EL2-only fixture."""
    pc = registers.get("PC")
    link = registers.get("X30")
    pstate = registers.get("PSTATE")
    if image_range is None:
        return False
    image_start, image_end = image_range
    # The handoff seeds X30 with efi_return_trap. Its bounded loop is
    # `msr DAIFSet; wfe; b .Lhalt_start`; both addresses must also lie within
    # the EFI image range recovered from the live loader context.
    return (pc is not None and link is not None and pstate is not None
            and pstate & 0xC == 0x4
            and image_start <= link < image_end and image_start <= pc < image_end
            and link <= pc <= link + 12
            and (pc - link) % 4 == 0)


def _guest_kernel_base(qmp, directory: Path, values: dict) -> int | None:
    pointer = values.get("X19")
    if pointer is None or not 0x40000000 <= pointer <= 0x4FFFFF80:
        return None
    try:
        info = qmp.read_physical(directory, pointer, 128, "mmu-boot-info.bin")
    except (OSError, RuntimeError):
        return None
    if struct.unpack_from("<Q", info)[0] != BOOT_INFO_MAGIC:
        return None
    version, size = struct.unpack_from("<II", info, 8)
    if version != 1 or size != 128:
        raise RuntimeError("guest boot-info header changed during MMU test")
    return struct.unpack_from("<Q", info, 64)[0]


def audit_enabled_tables(qmp, directory: Path, result: dict, kernel: Path) -> dict:
    import qemu_mmu_table_audit as table_audit

    if not 32 <= result["pa_bits"] <= 48:
        raise ValueError("guest reported an unsupported PA width")
    pages = table_audit.collect_table_pages(
        lambda address: qmp.read_physical(
            directory, address, PAGE, f"table-{address:x}.bin"),
        result["root_pa"], pa_bits=result["pa_bits"],
        max_pages=table_audit.MAX_TABLE_PAGES if hasattr(table_audit, "MAX_TABLE_PAGES")
        else 512,
    )
    mappings = table_audit.decode_page_tables(
        pages, result["root_pa"], pa_bits=result["pa_bits"])
    if len(pages) != result["baseline_table_count"] + 3:
        raise ValueError("post-enable table count differs from baseline plus three alias tables")
    expected_leaves = (result["baseline_leaf_count"]
                       + result["kernel_stack_bytes"] // PAGE
                       + result["exception_stack_bytes"] // PAGE)
    if len(mappings) != expected_leaves:
        raise ValueError("post-enable leaf count differs from baseline plus alias pages")

    # Reconstruct the full Task 5 expected identity map independently from
    # QMP boot-info/map/platform bytes, then add only the two Task 6 aliases.
    import qemu_memory_smoke as memory
    boot_info = qmp.read_physical(directory, result["boot_info"], 128,
                                  "task6-audit-bootinfo.bin")
    map_address, map_bytes, stride = struct.unpack_from("<QQQ", boot_info, 16)
    if (map_address, map_bytes) != (result["map_address"], result["map_bytes"]):
        raise ValueError("QMP boot-info and test result map ranges differ")
    map_blob = qmp.read_physical(directory, map_address, map_bytes,
                                 "task6-audit-map.bin")
    platform_blob = qmp.read_physical(directory, result["platform_out"], 1824,
                                      "task6-audit-platform.bin")
    fdt_address, fdt_bytes = struct.unpack_from("<QQ", boot_info, 48)
    fdt_blob = qmp.read_physical(directory, fdt_address, fdt_bytes,
                                 "task6-audit-fdt.bin")
    import qemu_platform_smoke as platform
    discovered = platform.decode_platform_fdt(fdt_blob)
    authorized_virtio = [(base, size) for kind, base, size in discovered
                         if kind == "virtio-mmio"]
    exclusions = (
        (result["boot_info"], 128),
        (map_address, map_bytes),
        (fdt_address, fdt_bytes),
        (result["kernel_base"], result["kernel_bytes"]),
        (result["kernel_stack_base"], result["kernel_stack_bytes"]),
        (result["exception_stack_base"], result["exception_stack_bytes"]),
        (result["platform_out"], 1824),
        (result["memory_state"], 20544),
    )
    for address, size in exclusions:
        if size <= 0 or address < 0 or address > (1 << 64) - 1 - size:
            raise ValueError("invalid retained-range exclusion in MMU test result")
    extents = memory.usable_extents(
        map_blob, stride, [(address, address + size) for address, size in exclusions])
    task5_result = {
        "kernel_base": result["kernel_base"],
        "kernel_bytes": result["kernel_bytes"],
        "stack_base": result["kernel_stack_base"],
        "stack_bytes": result["kernel_stack_bytes"],
        "exception_stack_base": result["exception_stack_base"],
        "exception_stack_bytes": result["exception_stack_bytes"],
        "boot_info": result["boot_info"],
        "platform_out": result["platform_out"],
    }
    expected = table_audit.expected_mappings(
        extents, task5_result, kernel, boot_info, platform_blob, authorized_virtio)
    for virtual, physical, size in (
        (result["kernel_alias_base"], result["kernel_stack_base"],
         result["kernel_stack_bytes"]),
        (result["exception_alias_base"], result["exception_stack_base"],
         result["exception_stack_bytes"]),
    ):
        if (virtual % PAGE or physical % PAGE or size <= 0 or size % PAGE
                or virtual > (1 << 39) - size):
            raise ValueError("invalid stack alias range in MMU test result")
        expected.extend({
            "va": virtual + offset,
            "pa": physical + offset,
            "memory_type": "normal",
            "permission": "rw",
            "executable": False,
        } for offset in range(0, size, PAGE))
    table_audit.compare_mapping_sets(expected, mappings)
    alias_report = audit_stack_alias_mappings(mappings, result)
    return {"table_pages": len(pages), "leaves": len(mappings),
            "independent_leaves": len(expected), **alias_report}


def compare_full_mapping_sets(expected: list[dict], actual: list[dict]) -> list[dict]:
    """Use Task 5's independent exact VA/PA/attribute comparison for Task 6."""
    import qemu_mmu_table_audit as table_audit
    return table_audit.compare_mapping_sets(expected, actual)


def audit_test_fixture_page_isolation(symbol_addresses: dict[str, int]) -> dict:
    """Keep read-only synthetic boot metadata off mutable terminal/test pages."""
    required = ("k18_mmu_test_boot_info", "k18_mmu_test_result",
                "k18_mmu_test_map", "k18_fault_record")
    if any(name not in symbol_addresses for name in required):
        raise ValueError("linked ELF is missing a Task 6 layout symbol")
    pairs = (
        ("k18_mmu_test_boot_info", "k18_mmu_test_result"),
        ("k18_mmu_test_map", "k18_fault_record"),
    )
    for fixture, mutable in pairs:
        if symbol_addresses[fixture] // PAGE == symbol_addresses[mutable] // PAGE:
            raise ValueError(f"{fixture} and {mutable} share a page")
    return {"readonly_fixture_pages": 2, "mutable_record_pages": 2}


def run_qemu_case(efi: Path, kernel: Path, *, qemu: str,
                  firmware_code: Path, firmware_vars: Path, timeout: float,
                  expected_case: int | None = None,
                  expected_source_el: int = 1,
                  expected_live_status: int = 3) -> dict:
    """Boot one compile-time test case and obtain its terminal QMP evidence."""
    import qemu_asm_smoke as harness
    import qemu_platform_smoke as platform
    from check_kernel_elf import check_kernel_elf

    efi, kernel = efi.resolve(), kernel.resolve()
    elf_layout = check_kernel_elf(kernel)
    result_symbol = platform.elf_symbol(kernel, "k18_mmu_test_result")
    fault_symbol = platform.elf_symbol(kernel, "k18_fault_record")
    layout_symbols = {
        name: platform.elf_symbol(kernel, name)
        for name in ("k18_mmu_test_boot_info", "k18_mmu_test_result",
                     "k18_mmu_test_map", "k18_fault_record")
    }
    fixture_layout = audit_test_fixture_page_isolation(layout_symbols)
    markers = platform.BOOT_MARKERS
    serial = bytearray()
    seen = 0
    qmp = None
    connection = None
    kernel_base = None
    result_address = None
    fault_address = None
    fault_first_seen = None
    previous_fault_pc = None
    stable_fault_pc = 0
    result = None
    deadline = time.monotonic() + timeout
    args = argparse.Namespace(efi=efi, kernel=kernel, qemu=qemu,
                              firmware_code=firmware_code,
                              firmware_vars=firmware_vars)
    with platform.qemu_session(args) as (process, directory):
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before Task 6 evidence")
                ready = selector.select(min(0.05, max(0.0, deadline-time.monotonic())))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before Task 6 evidence")
                    serial.extend(chunk)
                    if len(serial) > harness.OUTPUT_LIMIT:
                        raise RuntimeError("QEMU serial output exceeded the bounded buffer")
                    lines = harness.TERMINAL_ESCAPE.sub(b"", serial).splitlines()
                    while seen < len(markers) and markers[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in markers[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(markers):
                    continue
                if qmp is None:
                    connection = socket.socket(socket.AF_UNIX)
                    connection.settimeout(max(0.01, deadline-time.monotonic()))
                    try:
                        connection.connect(str(directory / "qmp.sock"))
                    except OSError:
                        connection.close()
                        connection = None
                        continue
                    qmp = platform.QMP(connection, deadline)
                registers, _register_text = _registers(qmp)
                if (expected_source_el == 2
                        and is_el1_efi_return_trap(
                            registers, _efi_image_range(qmp, directory, registers))):
                    raise RuntimeError(
                        "EL2 source profile unavailable: firmware entered EFI app at EL1")
                if kernel_base is None:
                    kernel_base = _guest_kernel_base(qmp, directory, registers)
                    if kernel_base is not None:
                        result_address = kernel_base + result_symbol - elf_layout.load_min_vaddr
                        fault_address = kernel_base + fault_symbol - elf_layout.load_min_vaddr
                if kernel_base is None:
                    continue
                raw_result = None
                if result_address is not None:
                    try:
                        raw_result = qmp.read_physical(
                            directory, result_address, TEST_RESULT_BYTES, "mmu-test-result.bin")
                    except (OSError, RuntimeError):
                        raw_result = None
                result = None
                if raw_result is not None:
                    try:
                        result = decode_test_result(raw_result)
                    except ValueError:
                        result = None
                raw_fault = None
                if fault_address is not None:
                    try:
                        raw_fault = qmp.read_physical(
                            directory, fault_address, FAULT_RECORD_BYTES, "mmu-fault-record.bin")
                    except (OSError, RuntimeError):
                        raw_fault = None
                if raw_fault is not None and raw_fault[:8] == struct.pack("<Q", FAULT_MAGIC):
                    record = decode_fault_record(raw_fault)
                    mode = result["case"] if result is not None else expected_case
                    if mode in (None, 0):
                        raise RuntimeError("normal MMU case faulted unexpectedly")
                    if result is None:
                        continue
                    case = next((item for item in fault_cases()
                                 if item["mode"] == mode), None)
                    if case is None:
                        raise RuntimeError("fault record has no matching compile-time test case")
                    if result is not None and result["case"] != mode:
                        raise RuntimeError("fault record and test result identify different cases")
                    validate_live_fdt_expectation(
                        result["live_status"], result["live_fdt_address"],
                        result["live_fdt_bytes"], expected_live_status)
                    case = dict(case, elr=result["expected_elr"], far=result["expected_far"])
                    parsed = validate_fault_case(raw_fault, case)
                    if b"K18 ARM MMU continuation" in serial:
                        raise RuntimeError(f"fault case reached normal continuation: {case['name']}")
                    marker = b"K18 ARM terminal fault"
                    if serial.count(marker) > 1:
                        raise RuntimeError(f"fault case emitted multiple terminal markers: {case['name']}")
                    if marker not in serial:
                        if fault_first_seen is None:
                            fault_first_seen = time.monotonic()
                        pc = registers.get("PC")
                        stable_fault_pc = stable_fault_pc + 1 if pc == previous_fault_pc else 0
                        previous_fault_pc = pc
                        # The record is cache-cleaned before serial diagnostics.
                        # Allow the vector to finish output, then accept a quiet,
                        # stable terminal loop even when the strict UART profile
                        # intentionally leaves diagnostics unavailable.
                        if (time.monotonic() - fault_first_seen < 0.25
                                or stable_fault_pc < 2):
                            continue
                    boot_info = qmp.read_physical(
                        directory, result["boot_info"], 128, "task6-fault-bootinfo.bin")
                    source_el, = struct.unpack_from("<I", boot_info, 116)
                    if connection is not None:
                        connection.close()
                    return {"case": case["name"], "mode": case["mode"],
                            "fault": parsed["record"], "result": result,
                            "source_el": source_el,
                            "fixture_layout": fixture_layout,
                            "serial": harness.TERMINAL_ESCAPE.sub(b"", serial).decode(
                                "utf-8", errors="replace")}
                if (result is not None and registers.get("X29") == result_address
                        and result["status"] != 0):
                    if expected_case is not None and result["case"] != expected_case:
                        raise RuntimeError("compiled MMU test case differs from requested case")
                    if result["status"] != 1:
                        raise RuntimeError(
                            f"MMU test setup failed at stage {result['stage']}: {result!r}")
                    if result["case"] != 0:
                        continue
                    validate_live_fdt_expectation(
                        result["live_status"], result["live_fdt_address"],
                        result["live_fdt_bytes"], expected_live_status)
                    if b"K18 ARM MMU continuation" not in serial:
                        continue
                    sctlr_required = 0x81005  # M, C, I and WXN.
                    if result["sctlr"] & sctlr_required != sctlr_required:
                        raise RuntimeError("SCTLR_EL1 did not enable M/C/I/WXN")
                    if (result["ttbr0"] & ~0xFFF) != result["root_pa"]:
                        raise RuntimeError("active TTBR0 differs from the audited root")
                    if result["active_tcr"] != result["tcr"] or result["active_mair"] != result["mair"]:
                        raise RuntimeError("active TCR/MAIR differ from the built values")
                    if result["current_el"] != 4 or result["daif"] & 0x3C0 != 0x3C0:
                        raise RuntimeError("continuation is not masked at EL1h")
                    if not result["kernel_alias_base"] < result["active_sp"] <= result["kernel_alias_top"]:
                        raise RuntimeError("SP is outside the guarded kernel alias")
                    evidence = audit_enabled_tables(qmp, directory, result, kernel)
                    boot_info = qmp.read_physical(
                        directory, result["boot_info"], 128, "task6-final-bootinfo.bin")
                    source_el, = struct.unpack_from("<I", boot_info, 116)
                    if connection is not None:
                        connection.close()
                    return {"case": "normal", "mode": 0, "result": result,
                            "tables": evidence, "source_el": source_el,
                            "fixture_layout": fixture_layout,
                            "serial": harness.TERMINAL_ESCAPE.sub(b"", serial).decode(
                                "utf-8", errors="replace")}
        tail = harness.TERMINAL_ESCAPE.sub(b"", serial)[-1200:].decode(
            "utf-8", errors="replace")
        raise RuntimeError(
            f"QEMU timeout before Task 6 result/fault; regs={registers if qmp else {}} "
            f"result={result!r} serial_tail={tail!r}")


def positive_seconds(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a number of seconds") from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("timeout must be positive")
    return parsed


def build_test_variant(case: int, source_el: int,
                       expected_live_status: int = 3) -> tuple[Path, Path]:
    """Build an isolated test pair for one fault probe and firmware source EL."""
    if (not 0 <= case <= 7 or source_el not in (1, 2)
            or expected_live_status not in (0, 3)):
        raise ValueError("invalid Task 6 test variant")
    template = ROOT / "tools/phase2-build/mmu-test.json"
    manifest = json.loads(template.read_text(encoding="utf-8"))
    defines = [item for item in manifest["defines"]
               if not item.startswith(("K18_MMU_TEST_CASE=", "K18_TEST_EL2",
                                       "K18_MMU_EXPECT_LIVE_STATUS="))]
    defines.append(f"K18_MMU_TEST_CASE={case}")
    defines.append(f"K18_MMU_EXPECT_LIVE_STATUS={expected_live_status}")
    if source_el == 2:
        defines.append("K18_TEST_EL2=1")
    manifest["defines"] = defines
    build_root = ROOT / "build/phase2/generated-task6"
    manifest_dir = build_root / "manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / f"mmu-test-el{source_el}-case{case}.json"
    output = build_root / f"el{source_el}-case{case}"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    command = [
        sys.executable, str(ROOT / "tools/build_phase2_variant.py"),
        "--manifest", manifest_path.relative_to(ROOT).as_posix(),
        "--out", output.relative_to(ROOT).as_posix(),
    ]
    child_environment = os.environ.copy()
    child_environment["LIVE_PROFILE_STATUS"] = str(expected_live_status)
    completed = subprocess.run(command, cwd=ROOT, env=child_environment, check=False,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace")
    if completed.returncode:
        raise RuntimeError(f"Task 6 variant build failed: {completed.stdout[-2000:]}")
    return output / "BOOTAA64.EFI", output / "KERNEL.ELF"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=positive_seconds, default=40)
    parser.add_argument("--case", type=int, choices=range(8), default=None,
                        help="require this compile-time case; default detects it from QMP")
    parser.add_argument("--source-el", type=int, choices=(1, 2), default=1,
                        help="build/run this UEFI source exception level")
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3,
                        help="require validated DTB status 0 or strict FDT_MISSING status 3")
    args = parser.parse_args()
    try:
        efi, kernel = args.efi, args.kernel
        if args.case is not None and (args.case != 0 or args.source_el != 1):
            efi, kernel = build_test_variant(args.case, args.source_el,
                                             args.expect_live_status)
        evidence = run_qemu_case(
            efi, kernel, qemu=args.qemu,
            firmware_code=args.firmware_code, firmware_vars=args.firmware_vars,
            timeout=args.timeout, expected_case=args.case,
            expected_source_el=args.source_el,
            expected_live_status=args.expect_live_status)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"qemu_mmu_smoke: {error}\n")
    result = evidence["result"]
    print(f"QEMU/AAVMF MMU case {evidence['case']}: PASS; "
          f"source_EL={evidence.get('source_el', 'recorded-in-boot-info')}")
    if "fault" in evidence:
        record = evidence["fault"]
        print(f"terminal fault: vector={record['vector']} ESR=0x{record['esr']:016x} "
              f"ELR=0x{record['elr']:016x} FAR=0x{record['far']:016x} "
              f"SPSR=0x{record['spsr']:016x}")
    else:
        print(f"continuation: SP=0x{result['active_sp']:016x}; "
              f"SCTLR=0x{result['sctlr']:016x}; DAIF=0x{result['daif']:x}")
        tables = evidence["tables"]
        print(f"QMP full mapping audit: PASS; pages={tables['table_pages']} "
              f"exact_leaves={tables['leaves']}/{tables['independent_leaves']}; "
              f"aliases={tables['alias_leaves']} "
              f"guard_holes={tables['guard_pages']}")
    print(f"live firmware profile: {evidence['result']['live_status']} "
          f"{('validated DTB' if evidence['result']['live_status'] == 0 else 'FDT_MISSING')}")


if __name__ == "__main__":
    main()


def _instructions(source: str) -> list[str]:
    result = []
    for line in source.splitlines():
        line = line.split("//", 1)[0].strip().lower()
        if line and not line.endswith(":") and not line.startswith((".", "#")):
            result.append(" ".join(line.split()))
    return result


def audit_transition_source(source: str) -> list[str]:
    """Check the transition's required instruction order without executing it."""
    try:
        begin = source.index("k18_mmu_enable:")
        end = source.index("k18_mmu_enabled_continue:")
    except ValueError:
        return ["missing MMU transition or continuation symbol"]
    lines = _instructions(source[begin:end])
    required = ["msr daifset, #15", "dsb sy", "msr mair_el1, x2",
                "msr tcr_el1, x1", "msr ttbr0_el1, x0", "dsb sy",
                "tlbi vmalle1", "dsb sy", "isb", "mrs x9, sctlr_el1",
                "msr sctlr_el1, x9", "isb", "mov sp, x3",
                "b k18_mmu_enabled_continue"]
    cursor = 0
    failures = []
    for instruction in required:
        try:
            cursor = lines.index(instruction, cursor) + 1
        except ValueError:
            failures.append(f"missing or out-of-order instruction: {instruction}")
    if any("stp " in line and "[sp" in line for line in lines):
        failures.append("transition has a stack spill")
    if any("str " in line and "[sp" in line for line in lines):
        failures.append("transition has a stack store")
    return failures


def audit_no_old_stack_after_switch(source: str) -> list[str]:
    instructions = _instructions(source)
    try:
        begin = instructions.index("mov sp, x3")
    except ValueError:
        return ["missing stack switch or direct continuation branch"]
    following = instructions[begin:begin + 2]
    if len(following) != 2 or following[1] != "b k18_mmu_enabled_continue":
        return ["instructions after stack switch are not a direct branch"]
    if any("[sp" in instruction for instruction in following[1:]):
        return ["old-stack access after stack switch"]
    return []


def audit_alias_helper_frame(source: str) -> list[str]:
    """Ensure alias temporaries cannot overwrite the saved x29/x30 pair."""
    try:
        begin = source.index("k18_mmu_map_stack_aliases:")
        end = source.index("k18_mmu_enable:")
    except ValueError:
        return ["missing alias helper or MMU transition"]
    lines = _instructions(source[begin:end])
    required = (
        "stp x29, x30, [sp, #-112]!",
        "str x24, [sp, #96]",
        "str x26, [sp, #104]",
        "ldp x29, x30, [sp], #112",
    )
    missing = [f"missing alias frame invariant: {instruction}"
               for instruction in required if instruction not in lines]
    if any("[sp]" in instruction or "[sp, #8]" in instruction
           for instruction in lines if instruction.startswith(("str ", "stp "))):
        missing.append("alias temporary overlaps saved x29/x30 stack slots")
    return missing
