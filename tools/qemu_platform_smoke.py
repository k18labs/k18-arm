#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Run the platform guest contract and read its RAM result through QMP."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

import qemu_asm_smoke as harness
import qemu_mmio_map_probe
from mk_platform_fixture import fixture_cases

MAGIC = 0x315453455438314B
RESULT_SYMBOL = "k18_platform_test_result"
RESULT_SIZE = 128
RESULT = struct.Struct("<Q9I4x2Q4IQ5Q")
BOOT_MARKERS = (
    b"K18 ARM UEFI entry",
    b"K18 ARM kernel SHA-256 pin verified",
    b"K18 ARM kernel ELF loaded",
)
BOOT_INFO_MAGIC = 0x31544F4F4238314B
BOOT_INFO_SIZE = 128
PLATFORM_OUT_BYTES = 1824
RAM_START = 0x40000000
RAM_END = 0x50000000
FORBIDDEN = (
    b"K18 ARM platform discovery unexpected result",
    b"K18 ARM platform fixture FDT parse FAIL",
    b"K18 ARM platform fixture discovery FAIL",
    b"K18 ARM platform UART authorization assertion FAIL",
    b"K18 ARM platform virtio count assertion FAIL",
    b"K18 ARM platform reservation count assertion FAIL",
    b"K18 ARM platform timer node assertion FAIL",
    b"K18 ARM platform UART base assertion FAIL",
    b"K18 ARM platform UART size assertion FAIL",
    b"K18 ARM platform DMA coherency assertion FAIL",
    b"K18 ARM platform ready",
    b"K18 ARM virtio mapped",
)


def positive_seconds(value: str) -> float:
    return harness.positive_seconds(value)


def elf_symbol(path: Path, wanted: str) -> int:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        raise RuntimeError("kernel is not a little-endian ELF64 image")
    shoff, = struct.unpack_from("<Q", data, 40)
    shentsize, shnum, _shstr = struct.unpack_from("<HHH", data, 58)
    if shentsize < 64 or not shnum or shoff + shentsize * shnum > len(data):
        raise RuntimeError("kernel section table is out of bounds")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
                for i in range(shnum)]
    matches = []
    for section in sections:
        _name, kind, _flags, _addr, offset, size, link, _info, _align, entsize = section
        if kind != 2:  # SHT_SYMTAB
            continue
        if link >= len(sections) or entsize < 24 or offset + size > len(data):
            raise RuntimeError("kernel symbol table is malformed")
        strings_section = sections[link]
        strings_offset, strings_size = strings_section[4], strings_section[5]
        if strings_offset + strings_size > len(data):
            raise RuntimeError("kernel string table is out of bounds")
        strings = data[strings_offset:strings_offset + strings_size]
        for cursor in range(offset, offset + size, entsize):
            name_offset, _info, _other, shndx, value, _sym_size = struct.unpack_from(
                "<IBBHQQ", data, cursor)
            if name_offset >= len(strings):
                continue
            end = strings.find(b"\0", name_offset)
            if end < 0:
                continue
            if strings[name_offset:end].decode("ascii", errors="ignore") == wanted:
                if shndx == 0:
                    raise RuntimeError(f"kernel symbol {wanted} is undefined")
                matches.append(value)
    if len(matches) != 1:
        raise RuntimeError(f"expected one {wanted} symbol, found {len(matches)}")
    return matches[0]


RESULT_FIELDS = (
    "magic", "version", "status", "live_status", "fixtures", "failure_stage",
    "expected", "actual", "timer_expected", "map_case", "live_uart_base",
    "live_uart_bytes", "live_virtio_count", "live_flags", "live_reservations",
    "live_timer_node", "live_output_address", "live_fdt_address", "live_fdt_bytes",
    "live_map_address", "live_map_bytes", "live_descriptor_bytes",
)


def decode_result_record(data: bytes, address: int | None = None) -> dict:
    if len(data) != RESULT_SIZE:
        raise ValueError("RAM result record has the wrong length")
    values = RESULT.unpack(data)
    if values[0] != MAGIC or values[1] != 1:
        raise ValueError("RAM result record magic/version mismatch")
    result = dict(zip(RESULT_FIELDS, values))
    if address is not None:
        result["record_address"] = address
    return result


def _decode_fdt_nodes(blob: bytes) -> list[dict]:
    if len(blob) < 40 or struct.unpack_from(">I", blob)[0] != 0xD00DFEED:
        raise ValueError("invalid live FDT header")
    total, struct_off, strings_off, _reserve_off, version = struct.unpack_from(
        ">IIIII", blob, 4)
    strings_size, struct_size = struct.unpack_from(">II", blob, 32)
    if (version < 17 or total < 40 or total > len(blob)
            or struct_off > total or struct_size > total - struct_off
            or strings_off > total or strings_size > total - strings_off):
        raise ValueError("live FDT block bounds are invalid")
    strings = blob[strings_off:strings_off + strings_size]
    stop = struct_off + struct_size
    pos = struct_off
    nodes: list[dict] = []
    stack: list[int] = []
    ended = False
    while pos + 4 <= stop:
        token, = struct.unpack_from(">I", blob, pos)
        pos += 4
        if token == 1:
            end = blob.find(b"\0", pos, stop)
            if end < 0:
                raise ValueError("unterminated FDT node name")
            try:
                name = blob[pos:end].decode("ascii", "strict")
            except UnicodeDecodeError as error:
                raise ValueError("non-ASCII FDT node name") from error
            pos = (end + 4) & ~3
            parent = stack[-1] if stack else None
            nodes.append({"name": name, "props": {}, "parent": parent})
            stack.append(len(nodes) - 1)
        elif token == 2:
            if not stack:
                raise ValueError("unbalanced FDT end-node")
            stack.pop()
        elif token == 3:
            if not stack or pos + 8 > stop:
                raise ValueError("invalid FDT property header")
            length, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if length > stop - pos or nameoff >= len(strings):
                raise ValueError("FDT property outside bounds")
            name_end = strings.find(b"\0", nameoff)
            if name_end < 0:
                raise ValueError("unterminated FDT property name")
            try:
                prop_name = strings[nameoff:name_end].decode("ascii", "strict")
            except UnicodeDecodeError as error:
                raise ValueError("non-ASCII FDT property name") from error
            props = nodes[stack[-1]]["props"]
            if prop_name in props:
                raise ValueError("duplicate FDT property")
            props[prop_name] = blob[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            ended = True
            break
        else:
            raise ValueError("unknown FDT structure token")
    if not ended or stack or not nodes or nodes[0]["name"] != "":
        raise ValueError("incomplete FDT structure")
    return nodes


def _fdt_cells(node: dict, name: str) -> int:
    value = node["props"].get(name)
    if value is None:
        raise ValueError(f"missing {name}")
    if len(value) != 4:
        raise ValueError(f"invalid {name}")
    return struct.unpack(">I", value)[0]


def _root_cell_widths(root: dict) -> tuple[int, int]:
    ac, sc = _fdt_cells(root, "#address-cells"), _fdt_cells(root, "#size-cells")
    if ac not in (1, 2) or sc not in (1, 2):
        raise ValueError("unsupported root cell widths")
    return ac, sc


def _decode_platform_devices(nodes: list[dict]) -> list[tuple[str, int, int]]:
    root = nodes[0]
    if root["props"].get("compatible") != b"linux,dummy-virt\0":
        raise ValueError("root compatible is not the pinned singleton")
    root_ac, root_sc = _root_cell_widths(root)

    def enabled(index: int) -> bool:
        current: int | None = index
        while current is not None:
            status = nodes[current]["props"].get("status")
            if status is not None and status not in (b"okay\0", b"ok\0"):
                return False
            current = nodes[current]["parent"]
        return True

    found = []
    for index, node in enumerate(nodes):
        if index == 0 or not enabled(index):
            continue
        compat_raw = node["props"].get("compatible")
        if compat_raw is None or not compat_raw.endswith(b"\0"):
            continue
        compatible = compat_raw[:-1].split(b"\0")
        kind = ("pl011" if b"arm,pl011" in compatible else
                "virtio-mmio" if b"virtio,mmio" in compatible else None)
        if kind is None:
            continue
        parent = node["parent"]
        if parent is None:
            raise ValueError("candidate has no parent bus")
        if parent == 0:
            ac, sc = root_ac, root_sc
        else:
            bus = nodes[parent]
            if bus["parent"] != 0 or not enabled(parent):
                raise ValueError("unsupported or disabled candidate bus")
            if bus["props"].get("ranges") != b"":
                raise ValueError("candidate bus lacks explicit empty identity ranges")
            ac, sc = _fdt_cells(bus, "#address-cells"), _fdt_cells(bus, "#size-cells")
            if ac not in (1, 2) or sc not in (1, 2) or ac > root_ac or sc > root_sc:
                raise ValueError("unsupported child bus cell widths")
        reg = node["props"].get("reg", b"")
        width = (ac + sc) * 4
        if not reg or len(reg) != width:
            raise ValueError("candidate reg must contain one tuple")
        values = struct.unpack(">" + "I" * (ac + sc), reg)
        base = 0
        for value in values[:ac]:
            base = (base << 32) | value
        size = 0
        for value in values[ac:]:
            size = (size << 32) | value
        if not size or base + size > (1 << 64):
            raise ValueError("invalid candidate reg range")
        if kind == "virtio-mmio":
            interrupts = node["props"].get("interrupts", b"")
            if len(interrupts) != 12:
                raise ValueError("invalid virtio interrupts length")
            irq_type, number, flags = struct.unpack(">III", interrupts)
            if irq_type != 0 or number > 987 or flags not in (1, 4):
                raise ValueError("invalid virtio interrupt tuple")
        found.append((kind, base, size))
    return found


def _decode_dma_coherent_mask(nodes: list[dict]) -> int:
    """Independently derive per-virtio coherent bits from each parent chain."""
    def enabled(index: int) -> bool:
        current: int | None = index
        steps = 0
        while current is not None:
            if not 0 <= current < len(nodes) or steps >= len(nodes):
                raise ValueError("FDT parent chain is out of range or cyclic")
            status = nodes[current]["props"].get("status")
            if status is not None and status not in (b"okay\0", b"ok\0"):
                return False
            current = nodes[current]["parent"]
            steps += 1
        return True

    coherent_mask = 0
    candidate_index = 0
    for index, node in enumerate(nodes):
        compatible = node["props"].get("compatible", b"").split(b"\0")
        if index == 0 or b"virtio,mmio" not in compatible or not enabled(index):
            continue
        coherent = False
        noncoherent = False
        dma_parent_override = False
        current: int | None = index
        steps = 0
        while current is not None:
            if not 0 <= current < len(nodes) or steps >= len(nodes):
                raise ValueError("FDT DMA coherency ancestry is out of range or cyclic")
            props = nodes[current]["props"]
            if "interconnects" in props or "interconnect-names" in props:
                dma_parent_override = True
            coherent_value = props.get("dma-coherent")
            noncoherent_value = props.get("dma-noncoherent")
            if coherent_value is not None:
                if coherent_value:
                    raise ValueError("dma-coherent must be a zero-length marker")
                coherent = True
            if noncoherent_value is not None:
                if noncoherent_value:
                    raise ValueError("dma-noncoherent must be a zero-length marker")
                noncoherent = True
            if coherent and noncoherent:
                raise ValueError("conflicting DMA coherency markers on ancestry")
            current = nodes[current]["parent"]
            steps += 1
        if coherent and not dma_parent_override:
            coherent_mask |= 1 << candidate_index
        candidate_index += 1
    return coherent_mask


def decode_platform_fdt(blob: bytes) -> list[tuple[str, int, int]]:
    """Decode only enabled Task 3 candidates and supported identity buses."""
    return _decode_platform_devices(_decode_fdt_nodes(blob))


def _decode_memory_range(nodes: list[dict]) -> tuple[int, int]:
    memory = [node for node in nodes if node["props"].get("device_type") == b"memory\0"]
    if len(memory) != 1 or memory[0]["parent"] != 0:
        raise ValueError("expected one direct-root memory node")
    ac, sc = _root_cell_widths(nodes[0])
    split = ac * 4
    reg = memory[0]["props"].get("reg", b"")
    if len(reg) != split + sc * 4:
        raise ValueError("memory reg must contain one tuple")
    base = int.from_bytes(reg[:split], "big")
    size = int.from_bytes(reg[split:], "big")
    if not size or base + size >= 1 << 64:
        raise ValueError("invalid memory range")
    return base, size


def _prove_memory_coverage(memory: tuple[int, int], descriptors: list[dict]) -> None:
    base, size = memory
    end = base + size
    ranges = []
    for row in descriptors:
        if row["start"] >= end or row["end"] <= base:
            continue
        # Type 9 is physical RAM for this cross-check, including the EFI DTB.
        if not (1 <= row["type"] <= 7 or row["type"] == 9):
            raise ValueError("memory interval overlaps a non-RAM EFI descriptor")
        ranges.append((row["start"], row["end"]))
    covered = base
    for start, stop in sorted(ranges):
        if start > covered:
            break
        covered = max(covered, stop)
        if covered >= end:
            return
    raise ValueError("memory interval lacks full EFI RAM descriptor coverage")


def prove_task3_uart_coverage(uart: tuple[int, int], report: dict) -> None:
    base, size = uart
    if base < 0 or size <= 0 or base + size > (1 << 64):
        raise ValueError("invalid UART interval")
    low = base & ~4095
    high = (base + size + 4095) & ~4095
    # Scan the complete map before the generic contiguous coverage walk; a
    # later-sorted conflicting descriptor cannot be hidden by an early match.
    for desc in report["descriptors"]:
        if desc["start"] < high and low < desc["end"] and desc["type"] != 11:
            raise ValueError("UART rounded interval overlaps a non-MMIO descriptor")
    qemu_mmio_map_probe.prove_coverage([("pl011", base, size)], report)


def compare_live_discovery(fdt_blob: bytes, map_blob: bytes, descriptor_bytes: int,
                           output_blob: bytes, result: dict) -> dict:
    """Independently decode a bounded live FDT/map and compare discovery output."""
    if not 40 <= descriptor_bytes <= 4096 or descriptor_bytes % 8:
        raise ValueError("invalid EFI descriptor stride")
    if not map_blob or len(map_blob) > 1048576 or len(map_blob) % descriptor_bytes:
        raise ValueError("invalid EFI memory map length")
    if len(output_blob) != PLATFORM_OUT_BYTES:
        raise ValueError("platform output record has the wrong length")
    output_version, = struct.unpack_from("<I", output_blob, 8)
    if output_version != 4:
        raise ValueError("unsupported platform output ABI version")
    nodes = _decode_fdt_nodes(fdt_blob)
    devices = _decode_platform_devices(nodes)
    expected_coherent_mask = _decode_dma_coherent_mask(nodes)
    memory = _decode_memory_range(nodes)
    uart = [(base, size) for name, base, size in devices if name == "pl011"]
    virtio = sorted((base, size) for name, base, size in devices if name == "virtio-mmio")
    if len(uart) != 1 or len(virtio) > 32:
        raise ValueError("live FDT candidate counts are unsupported")
    for base, size in virtio:
        if (size != 0x200 or base < 0x0A000000
                or base + size > 0x0A004000):
            raise ValueError("live virtio interval is outside the measured aperture")
    for prior, current in zip(virtio, virtio[1:]):
        if prior[0] + prior[1] > current[0]:
            raise ValueError("live virtio intervals overlap")
    output_uart = struct.unpack_from("<QQ", output_blob, 24)
    output_virtio_count, = struct.unpack_from("<I", output_blob, 40)
    if output_virtio_count > 32:
        raise ValueError("platform output virtio count exceeds capacity")
    output_virtio = sorted(struct.unpack_from("<QQ", output_blob, 64 + i * 16)
                           for i in range(output_virtio_count))
    output_coherent_mask, = struct.unpack_from("<Q", output_blob, 56)
    if output_coherent_mask != expected_coherent_mask:
        raise ValueError("live virtio DMA-coherency proof differs from independent FDT decoding")
    if (output_uart != uart[0] or output_uart !=
            (result["live_uart_base"], result["live_uart_bytes"])):
        raise ValueError("live UART interval differs from independent FDT decoding")
    if output_virtio_count != len(virtio) or output_virtio != virtio:
        raise ValueError("live virtio intervals differ from independent FDT decoding")
    if output_virtio_count != result["live_virtio_count"]:
        raise ValueError("live virtio count differs from the guest result summary")
    out_flags, = struct.unpack_from("<I", output_blob, 16)
    out_ram_checks, = struct.unpack_from("<I", output_blob, 48)
    out_reservations, = struct.unpack_from("<I", output_blob, 52)
    out_timer, = struct.unpack_from("<I", output_blob, 44)
    if (out_flags != result["live_flags"]
            or out_reservations != result["live_reservations"]
            or out_timer != result["live_timer_node"]):
        raise ValueError("live output summary fields differ from the RAM result record")
    if out_ram_checks != 1:
        raise ValueError("expected one successful guest RAM cross-check")
    descriptors = []
    for off in range(0, len(map_blob), descriptor_bytes):
        kind, = struct.unpack_from("<I", map_blob, off)
        start, = struct.unpack_from("<Q", map_blob, off + 8)
        pages, = struct.unpack_from("<Q", map_blob, off + 24)
        if not pages or pages > ((1 << 64) - start) // 4096:
            raise ValueError("invalid EFI descriptor range")
        end = start + pages * 4096
        descriptors.append({"start": start, "end": end, "type": kind})
    report = {
        "descriptors": descriptors,
        "ram": [(d["start"], d["end"]) for d in descriptors
                if d["type"] in qemu_mmio_map_probe.EFI_RAM_TYPES],
    }
    prove_task3_uart_coverage(uart[0], report)
    _prove_memory_coverage(memory, descriptors)
    return {"uart": uart[0], "virtio": virtio, "memory": memory,
            "virtio_coherent_mask": output_coherent_mask,
            "descriptors": len(descriptors)}


class QMP:
    def __init__(self, connection: socket.socket, deadline: float):
        self.connection = connection
        self.deadline = deadline
        self.buffer = bytearray()
        self.sequence = 0
        if "QMP" not in self.receive():
            raise RuntimeError("missing QMP greeting")
        self.command("qmp_capabilities")

    def receive(self):
        while b"\n" not in self.buffer:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("QMP timed out")
            self.connection.settimeout(remaining)
            try:
                chunk = self.connection.recv(4096)
            except TimeoutError as error:
                raise RuntimeError("QMP timed out") from error
            if not chunk or len(self.buffer) + len(chunk) > 65536:
                raise RuntimeError("closed or oversized QMP response")
            self.buffer.extend(chunk)
        line, _, self.buffer = self.buffer.partition(b"\n")
        reply = json.loads(line)
        if not isinstance(reply, dict):
            raise RuntimeError("malformed QMP response")
        return reply

    def command(self, name: str, **arguments):
        self.sequence += 1
        request = {"execute": name, "id": self.sequence, "arguments": arguments}
        self.connection.settimeout(max(0.01, self.deadline - time.monotonic()))
        self.connection.sendall(json.dumps(request).encode() + b"\r\n")
        while True:
            if self.deadline <= time.monotonic():
                raise RuntimeError("QMP command timed out")
            reply = self.receive()
            if "event" in reply:
                continue
            if reply.get("id") != self.sequence or "return" not in reply:
                raise RuntimeError(f"QMP {name} failed: {reply!r}")
            return reply["return"]

    def hmp(self, command: str) -> str:
        value = self.command("human-monitor-command", **{"command-line": command,
                                                               "cpu-index": 0})
        if not isinstance(value, str):
            raise RuntimeError(f"QMP HMP response is not text: {value!r}")
        return value

    def failure_registers(self) -> str:
        """Query CPU registers with a fresh short deadline after a guest timeout."""
        self.deadline = time.monotonic() + 2.0
        try:
            registers = self.hmp("info registers")
        except (OSError, RuntimeError, ValueError) as error:
            # A command may time out after QMP has already delivered its HMP
            # response with a stale request id; that error text still carries
            # the register dump, so parse it before giving up.
            registers = str(error)
        fields = ("ELR_EL1", "ELR", "ESR_EL1", "ESR", "FAR_EL1", "FAR", "X20", "X29", "SP", "PC")
        values = []
        for field in fields:
            match = re.search(rf"\b{field}=([0-9a-fA-F]+)\b", registers, re.IGNORECASE)
            if match:
                values.append(f"{field}={match.group(1)}")
        for field in ("ESR", "FAR", "X29", "SP", "PC"):
            if not any(value.startswith(f"{field}=") or value.startswith(f"{field}_EL1=")
                       for value in values):
                values.append(f"{field}=unavailable")
        return " ".join(values) if values else "QMP info registers returned no recognized fields"

    def read_guest_result(self, directory: Path):
        # x29 is the test kernel's stable result-record pointer while it parks.
        registers = self.hmp("info registers")
        match = re.search(r"\bX29=([0-9a-fA-F]{16})\b", registers)
        if not match:
            return None
        result_address = int(match.group(1), 16)
        if not 0x40000000 <= result_address <= 0x4FFFFFFF - RESULT_SIZE:
            return None
        output = directory / "platform-result.bin"
        output.unlink(missing_ok=True)
        response = self.hmp(f"pmemsave 0x{result_address:x} {RESULT_SIZE} platform-result.bin")
        if response or not output.exists() or output.stat().st_size != RESULT_SIZE:
            return None
        try:
            result = decode_result_record(output.read_bytes(), result_address)
        except ValueError:
            return None
        return result

    def read_physical(self, directory: Path, address: int, size: int, filename: str) -> bytes:
        if (size <= 0 or size > 1048576 or address < RAM_START
                or address > RAM_END - size):
            raise RuntimeError(
                f"QMP physical read 0x{address:x}+0x{size:x} is outside bounded guest RAM"
            )
        output = directory / filename
        output.unlink(missing_ok=True)
        response = self.hmp(f"pmemsave 0x{address:x} {size} {filename}")
        if response or not output.exists() or output.stat().st_size != size:
            raise RuntimeError("QMP failed to copy bounded guest RAM")
        return output.read_bytes()

    def verify_live_profile(self, directory: Path, result: dict) -> dict:
        registers = self.hmp("info registers")
        match = re.search(r"\bX19=([0-9a-fA-F]{16})\b", registers)
        if not match:
            raise RuntimeError("QMP could not locate the live boot_info pointer")
        boot_info_address = int(match.group(1), 16)
        if boot_info_address & 7:
            raise RuntimeError("live boot_info pointer is unaligned")
        boot_info = self.read_physical(directory, boot_info_address, BOOT_INFO_SIZE,
                                       "live-boot-info.bin")
        magic, version, size = struct.unpack_from("<QII", boot_info)
        if magic != BOOT_INFO_MAGIC or version != 1 or size != BOOT_INFO_SIZE:
            raise RuntimeError("live boot_info header changed after guest validation")
        map_address, map_bytes, descriptor_bytes = struct.unpack_from("<QQQ", boot_info, 16)
        descriptor_version, = struct.unpack_from("<I", boot_info, 40)
        fdt_address, fdt_bytes = struct.unpack_from("<QQ", boot_info, 48)
        if ((fdt_address, fdt_bytes, map_address, map_bytes, descriptor_bytes) !=
                (result["live_fdt_address"], result["live_fdt_bytes"],
                 result["live_map_address"], result["live_map_bytes"],
                 result["live_descriptor_bytes"])):
            raise RuntimeError("live result pointers/lengths differ from boot_info")
        if (descriptor_version != 1 or not 40 <= map_bytes <= 1048576
                or descriptor_bytes < 40 or descriptor_bytes % 8
                or map_bytes % descriptor_bytes or not 40 <= fdt_bytes <= 262144):
            raise RuntimeError("live FDT/map bounds are invalid for an expected OK profile")
        fdt = self.read_physical(directory, fdt_address, fdt_bytes, "live-fdt.bin")
        memory_map = self.read_physical(directory, map_address, map_bytes, "live-map.bin")
        output_address = result["live_output_address"]
        platform_output = self.read_physical(directory, output_address, PLATFORM_OUT_BYTES,
                                             "live-platform-output.bin")
        try:
            comparison = compare_live_discovery(fdt, memory_map, descriptor_bytes,
                                                platform_output, result)
        except ValueError as error:
            raise RuntimeError(f"independent live FDT/map comparison failed: {error}") from error
        return comparison


@contextmanager
def qemu_session(args, *, machine="virt", smp_cpus=1, cpu="cortex-a72"):
    with tempfile.TemporaryDirectory(prefix="k18-platform-qmp-") as name:
        directory = Path(name).resolve()
        disk = directory / "disk"
        boot_dir = disk / "EFI" / "BOOT"
        boot_dir.mkdir(parents=True)
        shutil.copyfile(args.efi, boot_dir / "BOOTAA64.EFI")
        shutil.copyfile(args.kernel, disk / "KERNEL.ELF")
        shutil.copyfile(args.firmware_vars, directory / "vars.fd")
        code = str(args.firmware_code.resolve()).replace(",", ",,")
        executable = shutil.which(args.qemu)
        if executable is None:
            raise FileNotFoundError(f"QEMU executable not found: {args.qemu}")
        environment = wrapper_environment()
        command = [str(Path(executable).resolve()), "-machine", machine, "-cpu", cpu,
                   "-smp", str(smp_cpus),
                   "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
                   "-monitor", "none",
                   "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                   "-drive", "if=pflash,format=raw,unit=1,file=vars.fd",
                   "-drive", "if=none,format=raw,id=boot,readonly=on,file=fat:disk",
                   "-device", "virtio-blk-device,drive=boot",
                   "-qmp", "unix:qmp.sock,server=on,wait=off"]
        with subprocess.Popen(command, cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            try:
                yield process, directory
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def wrapper_environment():
    """Resolve K18_QEMU in the caller's cwd before launch changes to a temp cwd."""
    environment = os.environ.copy()
    configured = environment.get("K18_QEMU")
    if not configured:
        return environment
    executable = shutil.which(configured)
    if executable is None and Path(configured).is_file():
        executable = configured
    if executable is None:
        raise FileNotFoundError(f"configured QEMU executable not found: {configured}")
    environment["K18_QEMU"] = str(Path(executable).resolve())
    return environment


def boot(args):
    elf_symbol(args.kernel, RESULT_SYMBOL)
    deadline = time.monotonic() + args.timeout
    output = bytearray()
    seen = 0
    connection = None
    qmp = None
    with qemu_session(args) as (process, directory):
        with harness.selectors.DefaultSelector() as selector:
            selector.register(process.stdout, harness.selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before RAM result")
                ready = selector.select(min(0.05, deadline - time.monotonic()))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before RAM result")
                    output.extend(chunk)
                    if len(output) > harness.OUTPUT_LIMIT:
                        raise RuntimeError("QEMU serial output limit exceeded")
                    clean = harness.TERMINAL_ESCAPE.sub(b"", output)
                    lines = clean.splitlines()
                    if any(line in FORBIDDEN for line in lines):
                        raise RuntimeError("guest emitted a forbidden MMIO diagnostic marker")
                    while seen < len(BOOT_MARKERS) and BOOT_MARKERS[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in BOOT_MARKERS[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(BOOT_MARKERS):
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
                    qmp = QMP(connection, deadline)
                try:
                    result = qmp.read_guest_result(directory)
                except RuntimeError as error:
                    if qmp is None or "timed out" not in str(error).lower():
                        raise
                    registers = qmp.failure_registers()
                    serial_elr = re.search(
                        rb"Synchronous Exception at 0x([0-9a-fA-F]+)", output)
                    elr = f"ELR={serial_elr.group(1).decode()} (serial) " if serial_elr else ""
                    tail = harness.TERMINAL_ESCAPE.sub(b"", output)[-1024:]
                    raise RuntimeError(
                        f"{error}; guest fault registers: {elr}{registers}; serial_tail={tail!r}; "
                        "ESR/FAR are reported only if QEMU exposes them in info registers"
                    ) from error
                if result is None or result["status"] == 0:
                    time.sleep(0.05)
                    continue
                if result["status"] != 1:
                    raise RuntimeError(
                        "guest RAM result failed: "
                        f"status={result['status']} live_status={result['live_status']} "
                        f"stage={result['failure_stage']} fixtures={result['fixtures']} "
                        f"expected={result['expected']} actual={result['actual']}"
                    )
                if result["fixtures"] != len(fixture_cases()):
                    raise RuntimeError(f"guest fixture count mismatch: {result['fixtures']}")
                if result["live_status"] != args.expect_live_status:
                    raise RuntimeError(
                        f"live discovery status {result['live_status']} != "
                        f"expected {args.expect_live_status}"
                    )
                live_comparison = None
                if args.expect_live_status == 0:
                    live_comparison = qmp.verify_live_profile(directory, result)
                if connection:
                    connection.close()
                sys.stdout.buffer.write(harness.TERMINAL_ESCAPE.sub(b"", output))
                print(f"QMP RAM result: PASS; fixtures={result['fixtures']}; "
                      f"live_status={result['live_status']}; "
                      f"record_pa=0x{result['record_address']:x}")
                if live_comparison is not None:
                    print("Independent live FDT/map comparison: PASS; "
                          f"uart={live_comparison['uart']} "
                          f"virtio={len(live_comparison['virtio'])} "
                          f"coherent_mask=0x{live_comparison['virtio_coherent_mask']:08x} "
                          f"descriptors={live_comparison['descriptors']}")
                return result
        tail = harness.TERMINAL_ESCAPE.sub(b"", output)[-1024:]
        registers = qmp.failure_registers() if qmp is not None else "QMP unavailable"
        serial_elr = re.search(rb"Synchronous Exception at 0x([0-9a-fA-F]+)", output)
        elr = f"ELR={serial_elr.group(1).decode()} (serial) " if serial_elr else ""
        if connection:
            connection.close()
        raise RuntimeError(
            "QEMU timed out before the guest RAM result completed; "
            f"boot_markers={seen}/{len(BOOT_MARKERS)} serial_tail={tail!r}; "
            f"guest fault registers: {elr}{registers}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--timeout", type=positive_seconds, default=24)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3, 4, 7), default=3)
    args = parser.parse_args()
    try:
        boot(args)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
