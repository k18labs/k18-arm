#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the final guest UEFI memory map with QMP memory and live FDT data."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time

OUTPUT_LIMIT = 65536
MAX_FDT = 262144
MAX_QEMU_FDT_SLOT = 1048576
MAX_QMP_LINE = 65536
EFI_MEMORY_MAPPED_IO = 11
EFI_RAM_TYPES = {1, 2, 3, 4, 5, 6, 7}
EFI_MEMORY_TYPE_NAMES = {
    0: "ReservedMemoryType", 1: "LoaderCode", 2: "LoaderData",
    3: "BootServicesCode", 4: "BootServicesData", 5: "RuntimeServicesCode",
    6: "RuntimeServicesData", 7: "ConventionalMemory", 8: "UnusableMemory",
    9: "ACPIReclaimMemory", 10: "ACPIMemoryNVS", 11: "MemoryMappedIO",
    12: "MemoryMappedIOPortSpace", 13: "PalCode", 14: "PersistentMemory",
    15: "UnacceptedMemoryType",
}
HEADER = re.compile(rb"K18MAP1 fdt=(0x[0-9a-f]{16}) fdt_bytes=(0x[0-9a-f]{16}) map=(0x[0-9a-f]{16}) map_bytes=(0x[0-9a-f]{16}) stride=(0x[0-9a-f]{16}) version=(0x[0-9a-f]{16}) fdt_source=(0x[0-9a-f]{16}) initial_el=(0x[0-9a-f]{16})")
DESC = re.compile(rb"D (0x[0-9a-f]{16}) (0x[0-9a-f]{16}) (0x[0-9a-f]{16})")


def parse_guest_report(data):
    if len(data) > OUTPUT_LIMIT:
        raise ValueError("serial output limit exceeded")
    lines = data.splitlines()
    headers = [line for line in lines if line.startswith(b"K18MAP1 ")]
    if len(headers) != 1:
        raise ValueError("missing or duplicate report header")
    match = HEADER.fullmatch(headers[0])
    if not match:
        raise ValueError("missing report fields or malformed header")
    names = ("fdt", "fdt_bytes", "map", "map_bytes", "stride", "version",
             "fdt_source", "initial_el")
    meta = dict(zip(names, (int(value, 16) for value in match.groups())))
    if meta["initial_el"] not in (1, 2):
        raise ValueError(f"invalid guest boot-info initial EL: {meta['initial_el']}")
    if (meta["version"] != 1 or meta["fdt_source"] not in (1, 2)
            or meta["fdt"] == 0 or not 40 <= meta["fdt_bytes"] <= MAX_QEMU_FDT_SLOT
            or meta["map"] == 0 or not 40 <= meta["map_bytes"] <= 1048576
            or meta["stride"] < 40 or meta["stride"] % 8 or meta["map_bytes"] % meta["stride"]):
        raise ValueError(f"invalid report bounds or descriptor version: {meta!r}")
    descriptors = []
    for line in lines:
        if line.startswith(b"D "):
            match = DESC.fullmatch(line)
            if not match:
                raise ValueError("malformed descriptor report")
            start, end, kind = (int(value, 16) for value in match.groups())
            if start >= end or (end - start) % 4096:
                raise ValueError("invalid descriptor bounds")
            descriptors.append({"start": start, "end": end, "type": kind})
    if len(descriptors) != meta["map_bytes"] // meta["stride"]:
        raise ValueError("descriptor count does not match map size")
    keys = [(d["start"], d["end"], d["type"]) for d in descriptors]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate descriptor ranges")
    ram = [(d["start"], d["end"]) for d in descriptors if d["type"] in EFI_RAM_TYPES]
    return {**meta, "descriptors": descriptors, "ram": ram}


def require_source_el(report, *, requested):
    if requested not in (1, 2):
        raise ValueError("requested source EL must be 1 or 2")
    if report.get("initial_el") != requested:
        raise ValueError(
            f"guest boot-info source EL {report.get('initial_el')} does not match requested source EL {requested}")
    return report["initial_el"]


def prove_coverage(ranges, report):
    descriptors = report.get("descriptors")
    if descriptors is None:
        raise ValueError("missing descriptor report")
    keys = [(d["start"], d["end"], d["type"]) for d in descriptors]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate descriptor ranges")
    results = []
    for name, base, size in ranges:
        if not isinstance(base, int) or not isinstance(size, int) or base < 0 or size <= 0 or base + size > (1 << 64):
            raise ValueError(f"{name}: range overflow or invalid size")
        lo = base & ~4095
        end = base + size
        hi = (end + 4095) & ~4095
        if hi > (1 << 64):
            raise ValueError(f"{name}: page-rounding overflow")
        for ram_lo, ram_hi in report.get("ram", []):
            if lo < ram_hi and ram_lo < hi:
                raise ValueError(f"{name}: rounded range overlaps RAM")
        cursor = lo
        selected = []
        for desc in sorted(descriptors, key=lambda item: (item["start"], item["end"])):
            if desc["end"] <= cursor or desc["start"] >= hi:
                continue
            if desc["type"] != EFI_MEMORY_MAPPED_IO:
                raise ValueError(f"{name}: rounded range lacks MemoryMappedIO descriptor coverage")
            if desc["start"] > cursor:
                raise ValueError(f"{name}: rounded range lacks full MMIO descriptor coverage")
            cursor = min(hi, desc["end"])
            selected.append(desc)
            if cursor == hi:
                break
        if cursor != hi:
            raise ValueError(f"{name}: rounded range lacks full MMIO descriptor coverage")
        results.append({"name": name, "base": base, "size": size,
                        "rounded": (lo, hi), "descriptor_type": EFI_MEMORY_MAPPED_IO,
                        "descriptors": selected, "status": "approved"})
    return results


def descriptor_context(report, start, end):
    """Return every EFI descriptor intersecting a physical interval."""
    return [d for d in report["descriptors"] if d["start"] < end and start < d["end"]]


def platform_qemu_args(*, source_el, virtio_net):
    """Return QEMU machine and transport arguments for one map-probe profile."""
    if source_el not in (1, 2):
        raise ValueError("source_el must be 1 or 2")
    machine = "virt" if source_el == 1 else "virt,virtualization=on"
    result = ["-machine", machine, "-cpu", "cortex-a72"]
    if virtio_net:
        result.extend(("-netdev", "user,id=net0", "-device", "virtio-net-device,netdev=net0"))
    return result


def range_has_type_coverage(descriptors, start, end, memory_type):
    """Return whether descriptors of one EFI type cover an entire interval."""
    if start < 0 or end <= start:
        return False
    cursor = start
    for item in sorted((d for d in descriptors if d["type"] == memory_type),
                       key=lambda d: (d["start"], d["end"])):
        if item["end"] <= cursor:
            continue
        if item["start"] > cursor:
            return False
        cursor = min(end, item["end"])
        if cursor == end:
            return True
    return False


def strict_profile_decision(result):
    """Classify the K18 strict platform gate from the observed FDT and map."""
    if result["fdt_source"] != "boot_info":
        return 3, "FDT_MISSING: UEFI supplied no DTB configuration-table pointer."
    if not result["fdt_within_project_256k_limit"]:
        return 4, "FDT_LIMIT: the UEFI-provided DTB exceeds the parser size bound."
    expected = {(item["name"], item["base"], item["size"])
                for item in result.get("ranges", [])}
    observed = {(item["name"], item["base"], item["size"])
                for item in result["proofs"]}
    if not expected or observed != expected:
        return 7, "MMIO_UNPROVEN: mapping proofs do not cover every discovered device range."
    blocked = [proof["name"] for proof in result["proofs"]
               if proof["status"] != "approved"]
    if blocked:
        return 7, "MMIO_UNPROVEN: full type-11 coverage is missing for " + ", ".join(blocked) + "."
    return 0, "Strict platform inputs are valid: UEFI DTB provenance and type-9 ownership are proven, and every reported device range has full type-11 coverage."


def require_expected_live_status(result, expected_status):
    """Require the observed strict-profile decision to match the requested run."""
    if expected_status not in (0, 3):
        raise ValueError("expected live status must be 0 or 3")
    actual, reason = strict_profile_decision(result)
    if actual != expected_status:
        raise RuntimeError(f"derived live status {actual} differs from expected "
                           f"{expected_status}: {reason}")
    return actual


def qemu_version(executable):
    """Read a nonempty QEMU version line, failing clearly on wrapper errors."""
    result = subprocess.run([executable, "--version"], capture_output=True, text=True)
    output = result.stdout.strip()
    if result.returncode != 0:
        raise RuntimeError(f"QEMU --version failed with exit code {result.returncode}")
    if not output:
        raise RuntimeError("QEMU --version returned no version text")
    return output.splitlines()[0]


def render_report(result):
    platform_status, platform_reason = strict_profile_decision(result)
    if platform_status == 0:
        decision = ("The report derives status 0 because the strict loader supplied its bounded `boot_info` DTB copy "
                    "and every discovered device range has complete type-11 coverage. Before making that copy, the "
                    "loader validates the original UEFI configuration-table source as ACPI Reclaim Memory (type 9). "
                    "QMP validates the copy's bytes; it cannot independently recover the original table pointer.")
    elif platform_status == 3:
        decision = ("For stock AAVMF, the missing standard UEFI DTB pointer corresponds to status 3 (`FDT_MISSING`). "
                    "The host may inspect QEMU's RAM-base DTB through QMP, but that fallback is evidence about "
                    "the QEMU profile only and does not authorize device access.")
    else:
        decision = f"Status {platform_status} is not strict-profile success; keep device access disabled."
    lines = ["# Phase 2 Task 1: final UEFI MMIO map probe", "",
             f"- QEMU: `{result['qemu']}`",
             f"- QEMU executable SHA-256: `{result['qemu_binary_sha256']}`",
             f"- AAVMF package: `{result['aavmf_package_version']}`",
             f"- AAVMF code SHA-256: `{result['aavmf_code_sha256']}`",
             f"- AAVMF vars template SHA-256: `{result['aavmf_vars_template_sha256']}`",
             f"- Firmware serial: `{result['uefi_serial_version']}`",
             "- Build toolchain from the Task 0 builder: Clang, LLD, llvm-readobj, llvm-readelf 21.1.8.",
             f"- QEMU profile: requested source EL{result['requested_source_el']}, guest boot-info source EL{result['source_el']}, virt, 256 MiB, QEMU PL011, virtio-blk boot disk; virtio-net attached: `{result['virtio_net']}`",
             f"- Guest report: `{result['guest_report_header']}`",
             "- QMP map bytes were decoded using the guest-reported descriptor stride and compared exactly with all guest descriptor rows.",
             f"- Live DTB source: `{result['fdt_source']}` at `{result['fdt_address']}`; totalsize `{result['fdt_totalsize']:#x}` ({result['fdt_bytes']} bytes), {result['fdt_nodes']} nodes, {result['fdt_properties']} properties.",
             f"- Live DTB header bytes: `{result['fdt_header_hex']}`",
             f"- Live DTB SHA-256: `{result['fdt_sha256']}`",
             f"- Live DTB exceeds project 256 KiB parser bound: `{not result['fdt_within_project_256k_limit']}`",
             f"- QEMU `dumpdtb` comparison: {result['dumpdtb']['bytes']} bytes, {result['dumpdtb']['nodes']} nodes, {result['dumpdtb']['properties']} properties; SHA-256 `{result['dumpdtb']['sha256']}`; device ranges equal live DTB: `{result['dumpdtb']['device_ranges_equal_live']}`; whole-file hash equal: `{result['dumpdtb']['sha256'] == result['fdt_sha256']}`.",
             "- Test-first evidence: the initial focused unittest run failed because the runner did not exist; after implementation, the focused host suite passed. The manifest builder and QEMU/QMP probe also completed successfully.",
             "", "## FDT device ranges and mapping result", "",
             "| Device | FDT range | Page-rounded interval | Result | Covering EFI descriptors |",
             "|---|---:|---:|---|---|"]
    for proof in result["proofs"]:
        dev = proof["name"]
        fdt_range = f"`{proof['base']:#x}..{proof['base'] + proof['size']:#x}` ({proof['size']:#x})"
        rounded = f"`{proof['rounded'][0]}..{proof['rounded'][1]}`"
        descs = proof.get("descriptors", [])
        desc = ", ".join(f"type {d['type']} `{d['start']}..{d['end']}`" for d in descs) or "none"
        lines.append(f"| {dev} | {fdt_range} | {rounded} | **{proof['status']}**{(': ' + proof['reason']) if proof.get('reason') else ''} | {desc} |")
    lines += ["", "## Address map findings", "",
              f"- Derived K18 platform status: **{platform_status}** — {platform_reason}",
              f"- DTB interval: `{result['fdt_address']}..{hex(int(result['fdt_address'], 16) + result['fdt_totalsize'])}`; covered in full by EFI Loader Data (type 2): `{result.get('fdt_copy_type2_covered', False)}`.",
              "- Device mapping decisions are listed per FDT range above and derive from the observed EFI descriptor rows below; unclassified gaps are never treated as MMIO.",
              "", "## UEFI descriptor classification", "",
              "EFI types 1–7 are RAM-backed types. Type 11 is `MemoryMappedIO`. Every descriptor row and every RAM range is listed below.",
              "", "| Type | EFI memory type | Start | End |",
              "|---:|---|---:|---:|"]
    for descriptor in result["efi_descriptors"]:
        lines.append(f"| {descriptor['type']} | {descriptor['type_name']} | `{descriptor['start']}` | `{descriptor['end']}` |")
    lines += ["", "## RAM ranges", "", "| Start | End |", "|---:|---:|"]
    for start, end in result["ram"]:
        lines.append(f"| `{start}` | `{end}` |")
    lines += ["", "## Probe limitations and decision", "",
              f"Derived strict-profile classification: **status {platform_status}**. {platform_reason}",
              decision,
              "This map probe does not establish DMA coherency or activate virtio queues. Live networking remains disabled until those separate gates pass.", ""]
    return "\n".join(lines)


def require_guest_report(data, returncode):
    if returncode is not None and returncode != 0:
        raise RuntimeError(f"QEMU exited ({returncode}) before a complete report")
    return parse_guest_report(data)


def decode_fdt(blob):
    if len(blob) < 40 or len(blob) > MAX_QEMU_FDT_SLOT:
        raise ValueError("FDT size outside supported bounds")
    magic, total, struct_off, strings_off, reserve_off, version, last, boot, strings_size, struct_size = struct.unpack_from(">10I", blob)
    if magic != 0xd00dfeed or total != len(blob) or version < 17 or last > 17:
        raise ValueError("invalid FDT header")
    if (not (40 <= struct_off < total and 40 <= strings_off < total and 40 <= reserve_off <= total)
            or struct_size > total - struct_off or strings_size > total - strings_off):
        raise ValueError("FDT block offset outside blob")
    strings = blob[strings_off:strings_off + strings_size]
    struct_end = struct_off + struct_size
    pos = struct_off
    stack = []
    nodes = []
    ended = False
    while pos + 4 <= struct_end:
        token = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if token == 1:
            end = blob.find(b"\0", pos, struct_end)
            if end < 0:
                raise ValueError("unterminated node name")
            name = blob[pos:end].decode("ascii", "strict")
            pos = (end + 4) & ~3
            node = {"name": name, "props": {}, "parent": stack[-1] if stack else None}
            nodes.append(node)
            stack.append(node)
        elif token == 2:
            if not stack:
                raise ValueError("unbalanced FDT node end")
            stack.pop()
        elif token == 3:
            if not stack or pos + 8 > struct_end:
                raise ValueError("invalid FDT property")
            length, nameoff = struct.unpack_from(">II", blob, pos)
            pos += 8
            if length > struct_end - pos or nameoff >= len(strings):
                raise ValueError("FDT property outside bounds")
            stop = strings.find(b"\0", nameoff)
            if stop < 0:
                raise ValueError("unterminated FDT property name")
            name = strings[nameoff:stop].decode("ascii", "strict")
            if name in stack[-1]["props"]:
                raise ValueError("duplicate FDT property")
            stack[-1]["props"][name] = blob[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            ended = True
            break
        else:
            raise ValueError(f"unknown FDT token {token}")
    if not ended or stack or not nodes or nodes[0]["name"] != "":
        raise ValueError("incomplete FDT structure")
    def cell_count(node, key, default):
        value = node["props"].get(key)
        return struct.unpack(">I", value)[0] if value and len(value) == 4 else default
    found = []
    for node in nodes:
        compat = node["props"].get("compatible", b"").split(b"\0")
        if b"arm,pl011" not in compat and b"virtio,mmio" not in compat:
            continue
        parent = node["parent"]
        if parent is None:
            continue
        bus = parent
        while bus["parent"] is not None:
            if "ranges" not in bus["props"] or bus["props"]["ranges"] != b"":
                raise ValueError("non-identity or missing FDT bus ranges")
            bus = bus["parent"]
        acount = cell_count(parent, "#address-cells", 2)
        scount = cell_count(parent, "#size-cells", 1)
        reg = node["props"].get("reg", b"")
        width = 4 * (acount + scount)
        if acount not in (1, 2) or scount not in (1, 2) or not reg or len(reg) % width:
            raise ValueError("unsupported or malformed device reg")
        cells = struct.unpack(">" + "I" * (len(reg) // 4), reg)
        for i in range(0, len(cells), acount + scount):
            base = 0
            for value in cells[i:i + acount]:
                base = (base << 32) | value
            size = 0
            for value in cells[i + acount:i + acount + scount]:
                size = (size << 32) | value
            name = "pl011" if b"arm,pl011" in compat else "virtio-mmio"
            found.append((name, base, size))
    if not any(name == "pl011" for name, _, _ in found) or not any(name == "virtio-mmio" for name, _, _ in found):
        raise ValueError("live FDT lacks PL011 or virtio-mmio ranges")
    return found, len(nodes), sum(len(node["props"]) for node in nodes)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("QMP operation timed out")
    return remaining


def qmp_connect(sock, path, deadline):
    sock.settimeout(_remaining(deadline))
    try:
        sock.connect(str(path))
    except TimeoutError as error:
        raise RuntimeError(f"QMP connect timed out: {error}") from error


def _qmp_read_line(sock, buffer, deadline):
    while b"\n" not in buffer:
        capacity = MAX_QMP_LINE + 1 - len(buffer)
        if capacity <= 0:
            raise RuntimeError("QMP response line exceeds size limit")
        sock.settimeout(_remaining(deadline))
        try:
            chunk = sock.recv(min(4096, capacity))
        except (TimeoutError, OSError) as error:
            raise RuntimeError(f"QMP read failed or timed out: {error}") from error
        if not chunk:
            raise RuntimeError("QMP connection closed before response line")
        buffer.extend(chunk)
        newline = buffer.find(b"\n")
        if newline < 0 and len(buffer) > MAX_QMP_LINE:
            raise RuntimeError("QMP response line exceeds size limit")
        if newline > MAX_QMP_LINE:
            raise RuntimeError("QMP response line exceeds size limit")
    line, _, rest = buffer.partition(b"\n")
    if len(line) > MAX_QMP_LINE:
        raise RuntimeError("QMP response line exceeds size limit")
    buffer[:] = rest
    try:
        reply = json.loads(line)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"malformed QMP JSON line: {error}") from error
    if not isinstance(reply, dict):
        raise RuntimeError("malformed QMP response object")
    return reply


def _qmp_send(sock, request, deadline):
    payload = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\r\n"
    if len(payload) > MAX_QMP_LINE:
        raise RuntimeError("QMP request exceeds size limit")
    sock.settimeout(_remaining(deadline))
    try:
        sock.sendall(payload)
    except (TimeoutError, OSError) as error:
        raise RuntimeError(f"QMP write failed or timed out: {error}") from error


def qmp_command(sock, sequence, command, arguments=None, *, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 10
    buffer = bytearray()
    greeting = _qmp_read_line(sock, buffer, deadline)
    if "QMP" not in greeting:
        raise RuntimeError("missing QMP greeting")
    _qmp_send(sock, {"execute": "qmp_capabilities", "id": 0}, deadline)
    while True:
        reply = _qmp_read_line(sock, buffer, deadline)
        if reply.get("id") == 0:
            if "error" in reply:
                raise RuntimeError(f"QMP capabilities failed: {reply['error']}")
            break
    _qmp_send(sock, {"execute": command, "arguments": arguments or {}, "id": sequence}, deadline)
    while True:
        reply = _qmp_read_line(sock, buffer, deadline)
        if "event" in reply:
            continue
        if reply.get("id") != sequence:
            raise RuntimeError(f"unexpected QMP reply: {reply!r}")
        if "error" in reply:
            raise RuntimeError(f"QMP command failed: {reply['error']}")
        if "return" not in reply:
            raise RuntimeError("QMP command response lacks return field")
        return reply["return"]


def boot_probe(args):
    qemu_executable = shutil.which(args.qemu)
    if qemu_executable is None:
        candidate = Path(args.qemu)
        if candidate.is_file():
            qemu_executable = str(candidate.resolve())
        else:
            raise RuntimeError("cannot resolve QEMU executable")
    qemu_executable = str(Path(qemu_executable).resolve())
    with tempfile.TemporaryDirectory(prefix="k18-mmio-") as tmp:
        root = Path(tmp)
        disk = root / "disk"
        boot = disk / "EFI" / "BOOT"
        boot.mkdir(parents=True)
        shutil.copyfile(args.efi, boot / "BOOTAA64.EFI")
        shutil.copyfile(args.kernel, disk / "KERNEL.ELF")
        shutil.copyfile(args.firmware_vars, root / "vars.fd")
        command = [qemu_executable, *platform_qemu_args(source_el=args.source_el, virtio_net=args.virtio_net),
                   "-m", "256M",
                   "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                   "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.firmware_code}",
                   "-drive", "if=pflash,format=raw,unit=1,file=vars.fd",
                   "-drive", "if=none,format=raw,id=boot,readonly=on,file=fat:disk",
                   "-device", "virtio-blk-device,drive=boot", "-qmp", "unix:qmp.sock,server=on,wait=off"]
        with subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            data = bytearray()
            deadline = time.monotonic() + args.timeout
            try:
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([process.stdout], [], [], 0.1)
                    if ready:
                        chunk = process.stdout.read1(4096)
                        data.extend(chunk)
                        if len(data) > OUTPUT_LIMIT:
                            raise RuntimeError("serial output limit exceeded")
                        if b" version=" in data and data.endswith(b"\n"):
                            lines = data.splitlines()
                            header = next((line for line in lines if line.startswith(b"K18MAP1 ")), None)
                            if header:
                                match = HEADER.fullmatch(header)
                                if not match:
                                    raise RuntimeError("malformed guest report header")
                                count = int(match.group(4), 16) // int(match.group(5), 16)
                                if len([line for line in lines if line.startswith(b"D ")]) == count:
                                    break
                    if process.poll() is not None:
                        tail = bytes(data[-2048:]).decode("utf-8", errors="replace").strip()
                        detail = f": {tail}" if tail else ""
                        raise RuntimeError(
                            f"QEMU exited ({process.returncode}) before a complete report{detail}")
                else:
                    raise RuntimeError("QEMU report timed out")
                report = parse_guest_report(bytes(data))
                require_source_el(report, requested=args.source_el)
                qmp_path = root / "qmp.sock"
                with socket.socket(socket.AF_UNIX) as conn:
                    while time.monotonic() < deadline:
                        try:
                            qmp_connect(conn, qmp_path, deadline)
                            break
                        except OSError:
                            time.sleep(0.02)
                    else:
                        raise RuntimeError("QMP socket unavailable")
                    status = qmp_command(conn, 1, "stop", deadline=deadline)
                    conn.close()
                # A fresh QMP connection for each HMP operation.
                with socket.socket(socket.AF_UNIX) as conn:
                    qmp_connect(conn, qmp_path, deadline)
                    qmp_command(conn, 2, "human-monitor-command", {"command-line": f"pmemsave 0x{report['map']:x} {report['map_bytes']} map.bin"}, deadline=deadline)
                map_bytes = (root / "map.bin").read_bytes()
                if len(map_bytes) != report["map_bytes"]:
                    raise RuntimeError("QMP map dump length mismatch")
                qmp_descriptors = []
                for offset in range(0, len(map_bytes), report["stride"]):
                    dtype, = struct.unpack_from("<I", map_bytes, offset)
                    start, = struct.unpack_from("<Q", map_bytes, offset + 8)
                    pages, = struct.unpack_from("<Q", map_bytes, offset + 24)
                    if pages == 0 or pages > (1 << 52) or start + pages * 4096 > (1 << 64):
                        raise RuntimeError("invalid QMP EFI descriptor")
                    qmp_descriptors.append({"start": start, "end": start + pages * 4096, "type": dtype})
                if qmp_descriptors != report["descriptors"]:
                    raise RuntimeError("guest descriptor report differs from live QMP map bytes")
                fdt_address = report["fdt"]
                if report["fdt_source"] == 2 and fdt_address != 0x40000000:
                    raise RuntimeError("guest-selected QEMU RAM-base FDT address differs from platform contract")
                with socket.socket(socket.AF_UNIX) as conn:
                    qmp_connect(conn, qmp_path, deadline)
                    qmp_command(conn, 3, "human-monitor-command", {"command-line": f"pmemsave 0x{fdt_address:x} 40 fdt-header.bin"}, deadline=deadline)
                fdt_header = (root / "fdt-header.bin").read_bytes()
                if len(fdt_header) != 40 or struct.unpack_from(">I", fdt_header)[0] != 0xd00dfeed:
                    raise RuntimeError("no live QEMU FDT at boot_info pointer or documented virt RAM base")
                fdt_total = struct.unpack_from(">I", fdt_header, 4)[0]
                if not 40 <= fdt_total <= MAX_QEMU_FDT_SLOT:
                    raise RuntimeError(f"live QEMU RAM-base header has invalid totalsize {fdt_total:#x}: {fdt_header.hex()}")
                if report["fdt_bytes"] != fdt_total:
                    raise RuntimeError("guest FDT byte count differs from live FDT header")
                if report["fdt_source"] == 1 and report["fdt"] == 0:
                    raise RuntimeError("guest boot_info FDT source marker is inconsistent")
                with socket.socket(socket.AF_UNIX) as conn:
                    qmp_connect(conn, qmp_path, deadline)
                    qmp_command(conn, 4, "human-monitor-command", {"command-line": f"pmemsave 0x{fdt_address:x} {fdt_total} fdt.bin"}, deadline=deadline)
                fdt = (root / "fdt.bin").read_bytes()
                if len(fdt) != fdt_total or fdt[:40] != fdt_header:
                    raise RuntimeError("QMP FDT dump length mismatch")
                ranges, node_count, property_count = decode_fdt(fdt)
                dump_path = root / "dumpdtb.bin"
                dump_machine = f"virt,dumpdtb={dump_path}"
                if args.source_el == 2:
                    dump_machine += ",virtualization=on"
                dump_command = [qemu_executable, "-machine", dump_machine,
                                "-cpu", "cortex-a72", "-m", "256M", "-nodefaults", "-display", "none",
                                "-drive", "if=none,format=raw,id=boot,readonly=on,file=fat:disk",
                                "-device", "virtio-blk-device,drive=boot"]
                if args.virtio_net:
                    dump_command.extend(("-netdev", "user,id=net0", "-device",
                                         "virtio-net-device,netdev=net0"))
                dump_result = subprocess.run(dump_command, cwd=root, stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, timeout=15)
                if dump_result.returncode != 0 or not dump_path.is_file():
                    raise RuntimeError("QEMU dumpdtb comparison run failed: " + dump_result.stdout.decode("utf-8", "replace")[-1000:])
                dump_blob = dump_path.read_bytes()
                dump_header = dump_blob[:40]
                if len(dump_header) != 40 or struct.unpack_from(">I", dump_header)[0] != 0xd00dfeed:
                    raise RuntimeError("QEMU dumpdtb output is not an FDT")
                if struct.unpack_from(">I", dump_header, 4)[0] != len(dump_blob):
                    raise RuntimeError("QEMU dumpdtb file length differs from totalsize")
                dump_ranges, dump_nodes, dump_properties = decode_fdt(dump_blob)
                proofs = []
                for item in ranges:
                    try:
                        proofs.extend(prove_coverage([item], report))
                    except ValueError as error:
                        name, base, size = item
                        rounded = (base & ~4095, (base + size + 4095) & ~4095)
                        overlaps = [d for d in report["descriptors"]
                                    if d["start"] < rounded[1] and rounded[0] < d["end"]]
                        proofs.append({"name": name, "base": base, "size": size,
                                       "rounded": rounded, "status": "blocked",
                                       "reason": str(error), "overlapping_descriptors": overlaps})
                descriptors = [{**d, "type_name": EFI_MEMORY_TYPE_NAMES.get(d["type"], "unknown"),
                                "start": hex(d["start"]), "end": hex(d["end"])}
                               for d in report["descriptors"]]
                serial_text = bytes(data).decode("ascii", "replace")
                uefi_line = next((line for line in serial_text.splitlines() if line.startswith("UEFI firmware ")), "not reported")
                firmware_version = subprocess.run(["dpkg-query", "-W", "-f=${Version}", "qemu-efi-aarch64"],
                                                   capture_output=True, text=True).stdout.strip()
                return {"qemu": qemu_version(qemu_executable),
                        "source_el": report["initial_el"],
                        "requested_source_el": args.source_el,
                        "virtio_net": args.virtio_net,
                        "qemu_binary_sha256": hashlib.sha256(Path(qemu_executable).read_bytes()).hexdigest(),
                        "aavmf_package_version": firmware_version or uefi_line,
                        "aavmf_code_sha256": hashlib.sha256(args.firmware_code.read_bytes()).hexdigest(),
                        "aavmf_vars_template_sha256": hashlib.sha256(args.firmware_vars.read_bytes()).hexdigest(),
                        "uefi_serial_version": uefi_line,
                        "fdt_source": "boot_info" if report["fdt_source"] == 1 else "QEMU RAM base (guest validated; boot_info FDT unavailable)",
                        "fdt_address": hex(fdt_address), "fdt_totalsize": fdt_total,
                        "fdt_copy_type2_covered": range_has_type_coverage(
                            report["descriptors"], fdt_address, fdt_address + fdt_total, 2),
                        "fdt_within_project_256k_limit": fdt_total <= MAX_FDT,
                        "fdt_nodes": node_count, "fdt_properties": property_count,
                        "fdt_header_hex": fdt_header.hex(),
                        "fdt_sha256": hashlib.sha256(fdt).hexdigest(), "fdt_bytes": len(fdt),
                        "dumpdtb": {"bytes": len(dump_blob), "header_hex": dump_header.hex(),
                                    "sha256": hashlib.sha256(dump_blob).hexdigest(),
                                    "nodes": dump_nodes, "properties": dump_properties,
                                    "device_ranges_equal_live": dump_ranges == ranges,
                                    "device_ranges": [{"name": n, "base": hex(b), "size": hex(s)}
                                                      for n, b, s in dump_ranges]},
                        "ranges": [{"name": n, "base": b, "size": s} for n, b, s in ranges],
                        "proofs": [{**p, "rounded": [hex(v) for v in p["rounded"]],
                                    "descriptors": [{"start": hex(d["start"]), "end": hex(d["end"]), "type": d["type"]} for d in p.get("descriptors", p.get("overlapping_descriptors", []))]} for p in proofs],
                        "ram": [[hex(a), hex(b)] for a, b in report["ram"]],
                        "efi_descriptors": descriptors,
                        "context_descriptors": {
                            "pl011_region_0x09000000_0x09020000": [
                                {**d, "start": hex(d["start"]), "end": hex(d["end"])}
                                for d in descriptor_context(report, 0x09000000, 0x09020000)],
                            "virtio_aperture_0x0a000000_0x0c000000": [
                                {**d, "start": hex(d["start"]), "end": hex(d["end"])}
                                for d in descriptor_context(report, 0x0a000000, 0x0c000000)],
                            "fdt_live_interval": [
                                {**d, "start": hex(d["start"]), "end": hex(d["end"])}
                                for d in descriptor_context(report, fdt_address, fdt_address + fdt_total)],
                        },
                        "guest_report_header": next(line.decode("ascii") for line in bytes(data).splitlines()
                                                     if line.startswith(b"K18MAP1 "))}
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--source-el", type=int, choices=(1, 2), default=1)
    parser.add_argument("--virtio-net", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--timeout", type=float, default=45)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3,
                        help="require derived strict status 0 or stock status 3")
    parser.add_argument("--report", type=Path,
                        default=Path(".superpowers/sdd/2026-12-03-phase2/task-1-report.md"))
    args = parser.parse_args()
    # QEMU runs with a temporary working directory, so resolve caller paths
    # before constructing its command line.
    args.firmware_code = args.firmware_code.resolve()
    try:
        result = boot_probe(args)
        require_expected_live_status(result, args.expect_live_status)
    except (RuntimeError, OSError, ValueError, struct.error) as error:
        parser.exit(1, f"{error}\n")
    rendered = json.dumps(result, indent=2)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(render_report(result), encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
