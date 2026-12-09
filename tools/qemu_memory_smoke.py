#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-side reference checks for the bounded K18 page allocator."""

from __future__ import annotations

import struct
import argparse
from pathlib import Path
import os
import re
import select
import socket
import sys
import time

PAGE = 4096
MAX_DESCRIPTORS = 512
MAX_EXTENTS = 512
EFI_CONVENTIONAL_MEMORY = 7
MAX_FDT = 256 * 1024


def validate_live_fdt_profile(address: int, size: int, expected_status: int) -> str:
    """Require stock FDT_MISSING or a bounded loader-owned FDT copy."""
    if expected_status not in (0, 3):
        raise ValueError("expected live status must be 0 or 3")
    if expected_status == 3:
        if address or size:
            raise RuntimeError("FDT_MISSING profile unexpectedly supplied a DTB")
        return "FDT_MISSING (strict rejection)"
    if (address == 0 or address % PAGE or size < 40 or size > MAX_FDT
            or address >= (1 << 64) - size):
        raise RuntimeError("live DTB profile has an invalid bounded address or size")
    return "bounded loader-owned DTB copy"


def checked_map(blob: bytes, stride: int, version: int = 1) -> list[tuple[int, int, int]]:
    """Decode bounded EFI descriptors as (type, start, end), rejecting ambiguity."""
    if version != 1 or stride < 40 or stride & 7 or len(blob) < stride or len(blob) > 1_048_576:
        raise ValueError("invalid descriptor map envelope")
    if len(blob) % stride or len(blob) // stride > MAX_DESCRIPTORS:
        raise ValueError("descriptor count or byte length is invalid")
    rows = []
    for off in range(0, len(blob), stride):
        kind, = struct.unpack_from("<I", blob, off)
        start, = struct.unpack_from("<Q", blob, off + 8)
        pages, = struct.unpack_from("<Q", blob, off + 24)
        if not pages or start & (PAGE - 1) or pages > ((1 << 64) - 1) // PAGE:
            raise ValueError("descriptor range is empty or unaligned")
        size = pages * PAGE
        if start > (1 << 64) - 1 - size:
            raise ValueError("descriptor range wraps")
        rows.append((kind, start, start + size))
    ordered = sorted(rows, key=lambda row: row[1])
    if any(a[2] > b[1] for a, b in zip(ordered, ordered[1:])):
        raise ValueError("overlapping descriptors")
    return rows


def subtract(ranges: list[tuple[int, int]], cut: tuple[int, int]) -> list[tuple[int, int]]:
    start, end = cut
    if start >= end or start < 0 or end > (1 << 64) - 1:
        raise ValueError("invalid exclusion range")
    start &= -PAGE
    if end > (1 << 64) - PAGE:
        raise ValueError("rounded exclusion range wraps")
    end = (end + PAGE - 1) & -PAGE
    result = []
    for lo, hi in ranges:
        if end <= lo or start >= hi:
            result.append((lo, hi))
        else:
            if lo < start:
                result.append((lo, start))
            if end < hi:
                result.append((end, hi))
    result = [(lo, hi) for lo, hi in result if lo < hi]
    if len(result) > MAX_EXTENTS:
        raise ValueError("extent capacity exceeded")
    return result


def usable_extents(blob: bytes, stride: int, exclusions: list[tuple[int, int]],
                   version: int = 1) -> list[tuple[int, int]]:
    extents = sorted((start, end) for kind, start, end in checked_map(blob, stride, version)
                     if kind == EFI_CONVENTIONAL_MEMORY)
    merged: list[tuple[int, int]] = []
    for start, end in extents:
        if merged and merged[-1][1] == start:
            merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    extents = merged
    for cut in exclusions:
        extents = subtract(extents, cut)
    return subtract(extents, (0, PAGE))


def allocate(extents: list[tuple[int, int]], pages: int, align_pages: int,
             max_pa: int = 0) -> tuple[int, list[tuple[int, int]]]:
    """Model first-fit prefix allocation; max_pa=0 means no caller cap."""
    if pages <= 0 or align_pages <= 0 or pages > ((1 << 64) - 1) // PAGE:
        return 0, extents[:]
    size, align = pages * PAGE, align_pages * PAGE
    if align & (align - 1):
        return 0, extents[:]
    for index, (lo, hi) in enumerate(extents):
        base = (lo + align - 1) & -align
        end = base + size
        if end < base or (max_pa and end > max_pa) or end > hi:
            continue
        if base == 0:
            continue
        updated = extents[index + 1:] if end == hi else [(end, hi), *extents[index + 1:]]
        return base, updated
    return 0, extents[:]


def main_fixture_map() -> bytes:
    """Independent byte encoding of the three-row guest EFI fixture."""
    rows = ((7, 0x41008000, 8), (11, 0x09000000, 1), (7, 0x41000000, 8))
    blob = bytearray(120)
    for index, (kind, start, pages) in enumerate(rows):
        offset = index * 40
        struct.pack_into("<I", blob, offset, kind)
        struct.pack_into("<Q", blob, offset + 8, start)
        struct.pack_into("<Q", blob, offset + 24, pages)
    return bytes(blob)


RESULT_MAGIC = 0x315453454D38314B
RESULT_BYTES = 192
RESULT = struct.Struct("<Q5I4x7Q2I11Q8x")


def decode_result(data: bytes) -> dict:
    if len(data) != RESULT_BYTES:
        raise ValueError("memory result has the wrong size")
    v = RESULT.unpack(data)
    if v[0] != RESULT_MAGIC or v[1] != 1:
        raise ValueError("memory result magic/version mismatch")
    return dict(zip(("magic", "version", "status", "fixtures", "failure_stage",
                     "extent_count", "map_address", "map_bytes", "stride",
                     "state_address", "allocation", "allocation_bytes", "allocation2",
                     "exhausted", "zero_check", "live_fdt", "live_fdt_bytes",
                     "initial_extents", "descriptor_count", "allocation3",
                     "allocation3_bytes", "page_zero_base", "initial_start0",
                     "initial_end0", "initial_start1", "initial_end1"), v))


def compare_guest(result: dict, map_blob: bytes, state_blob: bytes) -> list[tuple[int, int]]:
    if result["status"] != 1 or result["fixtures"] != 17:
        raise ValueError("guest allocator fixture run did not pass")
    if result["allocation"] != 0x41004000 or result["allocation_bytes"] != 0x4000:
        raise ValueError("guest first allocation differs from expected aligned run")
    if (result["allocation2"] != 0x41008000 or result["allocation3"] != 0x41009000
            or result["allocation3_bytes"] != 7 * PAGE or result["exhausted"] != 1):
        raise ValueError("guest monotonic allocation/exhaustion result differs")
    if (result["zero_check"] != 1 or result["extent_count"] != 0
            or result["initial_extents"] != 2 or result["descriptor_count"] != 3):
        raise ValueError("guest did not prove exact zeroing or final extent count")
    if result["page_zero_base"] != 0x41000000:
        raise ValueError("guest page-zero fixture returned an unexpected run")
    if map_blob != main_fixture_map() or len(map_blob) != result["map_bytes"]:
        raise ValueError("QMP map bytes differ from the independent fixture encoding")
    expected = usable_extents(map_blob, result["stride"], [(0x41002000, 0x41004000)])
    if expected != [(result["initial_start0"], result["initial_end0"]),
                    (result["initial_start1"], result["initial_end1"])]:
        raise ValueError("guest initial conventional extents differ from host model")
    base, updated = allocate(expected, 4, 4, 0x41008000)
    if base != result["allocation"]:
        raise ValueError("host and guest first-fit allocation disagree")
    updated = [item for item in updated if item[0] < item[1]]
    rejected, unchanged = allocate(updated, 1, 1, 0x41008000)
    if rejected != 0 or unchanged != updated:
        raise ValueError("host oracle did not reject an allocation beyond max PA")
    base2, updated = allocate(updated, 1, 1, 0)
    if base2 != result["allocation2"]:
        raise ValueError("host and guest monotonic allocation disagree")
    base3, updated = allocate(updated, 7, 1, 0)
    if base3 != result["allocation3"] or updated:
        raise ValueError("host and guest complete-extent exhaustion disagree")
    if allocate(updated, 1, 1, 0)[0] != 0:
        raise ValueError("host oracle allocated after all usable pages were consumed")
    expected_final = updated
    count, = struct.unpack_from("<I", state_blob, 16)
    if count != result["extent_count"] or len(state_blob) < 64 + count * 16:
        raise ValueError("guest state extent table is outside the QMP copy")
    actual = [struct.unpack_from("<QQ", state_blob, 64 + i * 16) for i in range(count)]
    if actual != expected_final:
        raise ValueError(f"guest extents {actual!r} differ from host {expected_final!r}")
    return actual


def read_physical(qmp, directory: Path, address: int, size: int, filename: str) -> bytes:
    if size <= 0 or size > 1_048_576 or address < 0x40000000 or address > 0x50000000 - size:
        raise RuntimeError("QMP physical read is outside bounded guest RAM")
    output = directory / filename
    output.unlink(missing_ok=True)
    response = qmp.command("human-monitor-command", **{
        "command-line": f"pmemsave 0x{address:x} {size} {filename}"
    })
    if response or not output.exists() or output.stat().st_size != size:
        raise RuntimeError("QMP did not return the exact requested RAM bytes")
    return output.read_bytes()


def boot(args) -> dict:
    import qemu_asm_smoke as asm
    import qemu_platform_smoke as platform

    result_address = platform.elf_symbol(args.kernel, "k18_memory_test_result")
    state_symbol = platform.elf_symbol(args.kernel, "k18_memory_state")
    if not 0 < result_address < 0x100000:
        raise RuntimeError(f"test result symbol offset is invalid: 0x{result_address:x}")
    deadline = time.monotonic() + args.timeout
    output = bytearray()
    seen = 0
    connection = None
    qmp = None
    last_result_error = "(no result read)"
    with platform.qemu_session(args) as (process, directory):
        with asm.selectors.DefaultSelector() as selector:
            selector.register(process.stdout, asm.selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before RAM result")
                ready = selector.select(min(0.05, deadline - time.monotonic()))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before RAM result")
                    output.extend(chunk)
                    clean = asm.TERMINAL_ESCAPE.sub(b"", output)
                    lines = clean.splitlines()
                    while seen < len(platform.BOOT_MARKERS) and platform.BOOT_MARKERS[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in platform.BOOT_MARKERS[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(platform.BOOT_MARKERS):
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
                try:
                    registers = qmp.command("human-monitor-command", **{"command-line": "info registers"})
                except RuntimeError as error:
                    raise RuntimeError(f"QMP info-registers failed (markers={seen}): {error}") from error
                match = re.search(r"\bX20=([0-9a-fA-F]{16})\b", registers)
                if not match:
                    time.sleep(0.05)
                    continue
                record_address = int(match.group(1), 16)
                if not 0x40000000 <= record_address <= 0x50000000 - RESULT_BYTES:
                    time.sleep(0.05)
                    continue
                try:
                    record = read_physical(qmp, directory, record_address, RESULT_BYTES,
                                           "memory-result.bin")
                except RuntimeError as error:
                    raise RuntimeError(
                        f"QMP could not read result at 0x{record_address:x}: {error}; "
                        f"registers={registers[:1200]!r}"
                    ) from error
                try:
                    result = decode_result(record)
                except ValueError as error:
                    last_result_error = str(error)
                    time.sleep(0.05)
                    continue
                if result["status"] == 0:
                    time.sleep(0.05)
                    continue
                if result["status"] != 1:
                    raise RuntimeError(f"guest allocator failed at stage {result['failure_stage']}; "
                                       f"initial_extents={result['initial_extents']} "
                                       f"descriptor_count={result['descriptor_count']}")
                kernel_base = record_address - result_address
                if (kernel_base < 0x40000000 or kernel_base > 0x50000000
                        or result["state_address"] != kernel_base + state_symbol):
                    raise RuntimeError("guest state pointer does not match the linked kernel image")
                map_blob = read_physical(qmp, directory, result["map_address"],
                                         result["map_bytes"], "memory-map.bin")
                state_bytes = 64 + MAX_EXTENTS * 16
                state_blob = read_physical(qmp, directory, result["state_address"],
                                           state_bytes, "memory-state.bin")
                extents = compare_guest(result, map_blob, state_blob)
                live_profile = validate_live_fdt_profile(
                    result["live_fdt"], result["live_fdt_bytes"], args.expect_live_status)
                if connection:
                    connection.close()
                print(f"QMP allocator result: PASS; fixtures={result['fixtures']}; "
                      f"zeroed_bytes={result['allocation_bytes']}; extents={extents}; "
                      f"live_firmware={live_profile}")
                return result
    if connection:
        connection.close()
    tail = asm.TERMINAL_ESCAPE.sub(b"", output)[-1600:].decode("utf-8", errors="replace")
    raise RuntimeError(
        "QEMU timed out before the allocator RAM result completed; "
        f"boot_markers={seen}/{len(platform.BOOT_MARKERS)}; "
        f"result_address=0x{result_address:x}; last_result={last_result_error}; "
        f"serial_tail={tail!r}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=24)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3,
                        help="require validated DTB status 0 or strict FDT_MISSING status 3")
    args = parser.parse_args()
    try:
        boot(args)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"qemu_memory_smoke: {error}\n")


if __name__ == "__main__":
    main()
