#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot a fault-test kernel and require a complete terminal record and quiet halt."""

import argparse
import os
from pathlib import Path
import re
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import qemu_asm_smoke as harness
    from .check_kernel_elf import ELF_HEADER, PROGRAM_HEADER, PF_X, PT_LOAD, check_kernel_elf
else:
    import qemu_asm_smoke as harness
    from check_kernel_elf import ELF_HEADER, PROGRAM_HEADER, PF_X, PT_LOAD, check_kernel_elf


MARKERS = (
    b"K18 ARM kernel entry v1",
    b"K18 ARM vectors installed",
    b"K18 ARM terminal fault",
)
FORBIDDEN = (b"K18 ARM diagnostic UART ready",)
FIELDS = (b"record", b"vector", b"esr", b"elr", b"far", b"spsr")
RECORD_RE = re.compile(
    rb"record=([0-9a-f]{16})\r\n"
    rb"vector=([0-9a-f]{16})\r\n"
    rb"esr=([0-9a-f]{16})\r\n"
    rb"elr=([0-9a-f]{16})\r\n"
    rb"far=([0-9a-f]{16})\r\n"
    rb"spsr=([0-9a-f]{16})"
)
RECORD_MAGIC = b"544c55414638314b"  # 64-bit little-endian encoding of K18FAULT
OUTPUT_LIMIT = 64 * 1024
BRK_18_INSTRUCTION = 0xD4200300
QEMU_RAM_BASE = 0x40000000
QEMU_RAM_END = 0x50000000
PAGE_SIZE = 4096
BOOT_INFO_MAGIC = 0x31544F4F4238314B
BOOT_INFO_BYTES = 128
FAULT_RECORD_MAGIC = 0x544C55414638314B


def fault_instruction_offset(kernel):
    """Return the unique BRK #0x18 file offset relative to the ELF load base."""
    path = Path(kernel)
    layout = check_kernel_elf(path)
    data = path.read_bytes()
    (_ident, _kind, _machine, _version, _entry, phoff, _shoff, _flags, _ehsize,
     phentsize, phnum, *_rest) = ELF_HEADER.unpack_from(data)
    offsets = []
    for index in range(phnum):
        position = phoff + index * phentsize
        kind, flags, file_offset, vaddr, _paddr, filesz, _memsz, _align = \
            PROGRAM_HEADER.unpack_from(data, position)
        if kind != PT_LOAD or not flags & PF_X:
            continue
        for relative in range(0, filesz - 3, 4):
            instruction = struct.unpack_from("<I", data, file_offset + relative)[0]
            if instruction == BRK_18_INSTRUCTION:
                offsets.append(vaddr + relative - layout.load_min_vaddr)
    if len(offsets) != 1:
        raise RuntimeError("fault-test ELF must contain exactly one file-backed BRK #0x18")
    return offsets[0], layout.load_span


def _is_record_prefix(body):
    """Recognize a well-formed partial record without accepting trailing bytes."""
    if body.endswith(b"\r"):
        body = body[:-1]  # The CR and LF can arrive in separate pipe reads.
    lines = body.split(b"\r\n")
    if len(lines) > len(FIELDS):
        return False
    for index, line in enumerate(lines):
        prefix = FIELDS[index] + b"="
        if len(line) < len(prefix):
            return index == len(lines) - 1 and prefix.startswith(line)
        if not line.startswith(prefix):
            return False
        digits = line[len(prefix):]
        if len(digits) > 16 or any(byte not in b"0123456789abcdef" for byte in digits):
            return False
        if index < len(lines) - 1 and len(digits) != 16:
            return False
    return True


def _record_if_complete(output):
    """Return None until all fields arrive; reject malformed or trailing record output."""
    marker_position = output.find(MARKERS[-1])
    if marker_position < 0:
        return None
    tail = output[marker_position + len(MARKERS[-1]):]
    if not tail.startswith(b"\r\n"):
        return None
    body = tail[2:]
    has_final_crlf = body.endswith(b"\r\n")
    if has_final_crlf:
        body = body[:-2]  # Normalize exactly the record's final CRLF.
    match = RECORD_RE.fullmatch(body)
    if not match:
        if _is_record_prefix(body):
            return None  # Any record line, including the last one, can be fragmented.
        raise RuntimeError("terminal fault record is malformed or has trailing serial output")
    if not has_final_crlf:
        return None
    parsed = tuple(int(value, 16) for value in match.groups())
    if match.group(1) != RECORD_MAGIC:
        raise RuntimeError("terminal fault record magic is invalid")
    if parsed[1] != 4:
        raise RuntimeError("terminal fault did not use the EL1h synchronous vector")
    syndrome = parsed[2]
    if syndrome >> 26 != 0x3C or not (syndrome & (1 << 25)) or syndrome & 0xFFFF != 0x18:
        raise RuntimeError("terminal fault ESR does not describe the expected BRK #0x18")
    if parsed[4] != 0:
        raise RuntimeError("QEMU BRK #0x18 FAR must remain zero")
    elr = parsed[3]
    if elr & 3:
        raise RuntimeError("terminal fault ELR is not AArch64 instruction aligned")
    saved_pstate = parsed[5]
    if saved_pstate & 0x3FF != 0x3C5:
        raise RuntimeError("saved PSTATE is not masked EL1h")
    return parsed


def verify_fault_record(output, kernel):
    """Require a complete, ordered, fixed-width rendering of the 48-byte record."""
    fault_offset, load_span = fault_instruction_offset(kernel)
    result = _record_if_complete(output)
    if result is None:
        raise RuntimeError("terminal fault record is incomplete")
    values = result
    elr = values[3]
    if elr < fault_offset:
        raise RuntimeError("terminal fault ELR precedes the loaded kernel base")
    load_base = elr - fault_offset
    if load_base % PAGE_SIZE or load_base < QEMU_RAM_BASE or load_base + load_span > QEMU_RAM_END:
        raise RuntimeError("terminal fault ELR is outside the loaded executable QEMU RAM range")
    return output


def fault_record_address(register_text, boot_info, *, record_symbol, load_min, load_span):
    """Locate the terminal RAM record from x19 boot-info and the checked ELF symbol."""
    match = re.search(r"\bX19=([0-9a-fA-F]{16})\b", register_text)
    if not match:
        raise RuntimeError("QMP registers do not contain the kernel boot-info pointer")
    boot_info_address = int(match.group(1), 16)
    if (boot_info_address < QEMU_RAM_BASE or boot_info_address > QEMU_RAM_END - BOOT_INFO_BYTES
            or boot_info_address & 7):
        raise RuntimeError("QMP boot-info pointer is outside aligned guest RAM")
    if len(boot_info) != BOOT_INFO_BYTES:
        raise RuntimeError("QMP boot-info read has the wrong size")
    magic, version, size = struct.unpack_from("<QII", boot_info)
    if magic != BOOT_INFO_MAGIC or version != 1 or size != BOOT_INFO_BYTES:
        raise RuntimeError("QMP boot-info header is invalid")
    kernel_base, kernel_bytes = struct.unpack_from("<QQ", boot_info, 64)
    if (kernel_base < QEMU_RAM_BASE or kernel_base & (PAGE_SIZE - 1)
            or kernel_bytes != load_span or load_min < 0 or load_span <= 0
            or kernel_base > QEMU_RAM_END - kernel_bytes):
        raise RuntimeError("boot-info kernel range differs from the validated ELF layout")
    if record_symbol < load_min:
        raise RuntimeError("fault-record ELF symbol precedes the load base")
    offset = record_symbol - load_min
    if offset > load_span - 48:
        raise RuntimeError("fault-record ELF symbol lies outside the loaded kernel")
    address = kernel_base + offset
    if address < kernel_base or address > QEMU_RAM_END - 48:
        raise RuntimeError("fault-record address is outside guest RAM")
    return address


def verify_qmp_fault_record(record, kernel, *, kernel_base):
    """Validate all terminal-fault fields read from guest RAM through QMP."""
    if len(record) != 48:
        raise RuntimeError("QMP terminal fault record has the wrong size")
    magic, vector, syndrome, elr, far, saved_pstate = struct.unpack("<6Q", record)
    if magic != FAULT_RECORD_MAGIC:
        raise RuntimeError("QMP terminal fault record magic is missing or incomplete")
    if vector != 4:
        raise RuntimeError("QMP terminal fault used the wrong EL1h synchronous vector")
    if syndrome != 0xF2000018:
        raise RuntimeError("QMP terminal fault ESR differs from BRK #0x18")
    fault_offset, load_span = fault_instruction_offset(kernel)
    if elr != kernel_base + fault_offset:
        raise RuntimeError("QMP terminal fault ELR differs from the test BRK instruction")
    if elr < QEMU_RAM_BASE or elr + 4 > QEMU_RAM_END or far != 0:
        raise RuntimeError("QMP terminal fault ELR/FAR are outside the expected BRK state")
    if saved_pstate != 0x600003C5:
        raise RuntimeError("QMP terminal fault SPSR differs from the pinned masked EL1h profile")
    return {"magic": magic, "vector": vector, "esr": syndrome,
            "elr": elr, "far": far, "spsr": saved_pstate,
            "kernel_base": kernel_base, "kernel_span": load_span}


def verify_qmp_fault_evidence(serial, record, kernel, *, kernel_base):
    """Require the ordered pre-fault output and a real validated QMP RAM record."""
    if record is None:
        raise RuntimeError("timed out before QMP terminal RAM record")
    clean = harness.TERMINAL_ESCAPE.sub(b"", serial)
    positions = [clean.find(marker) for marker in MARKERS[:2]]
    if any(clean.count(marker) != 1 for marker in MARKERS[:2]):
        raise RuntimeError("QMP fault entry/vector markers must each occur exactly once")
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise RuntimeError("QMP fault run is missing ordered kernel entry/vector markers")
    after_vectors = clean[positions[-1] + len(MARKERS[1]):]
    if after_vectors.strip(b"\r\n"):
        raise RuntimeError("serial output continued after exception vectors were installed")
    if MARKERS[-1] in clean or any(marker in clean for marker in FORBIDDEN):
        raise RuntimeError("fault run emitted post-EBS serial or normal continuation output")
    return verify_qmp_fault_record(record, kernel, kernel_base=kernel_base)


def pre_fault_lines_drained(serial):
    """Require both pre-fault UART lines, including the final CR/LF, to be read."""
    clean = harness.TERMINAL_ESCAPE.sub(b"", serial)
    expected = MARKERS[0] + b"\r\n" + MARKERS[1] + b"\r\n"
    return clean.endswith(expected)


def _stage_and_command(efi, kernel, qemu, firmware_code, firmware_vars, directory):
    root = Path(directory)
    disk = root / "disk"
    boot_dir = disk / "EFI" / "BOOT"
    boot_dir.mkdir(parents=True)
    shutil.copyfile(efi, boot_dir / "BOOTAA64.EFI")
    shutil.copyfile(kernel, disk / "KERNEL.ELF")
    writable_vars = root / "vars.fd"
    shutil.copyfile(firmware_vars, writable_vars)
    code_arg = str(Path(firmware_code).resolve()).replace(",", ",,")
    vars_arg = str(writable_vars).replace(",", ",,")
    disk_arg = str(disk).replace(",", ",,")
    return [
        qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "256M",
        "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code_arg}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_arg}",
        "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{disk_arg}",
        "-device", "virtio-blk-device,drive=boot",
    ]


def boot(efi, kernel, qemu, firmware_code, firmware_vars, startup_timeout,
         output_timeout, halt_observation=3.0):
    """Run QEMU to a terminal record, then require a live, silent halt window."""
    with tempfile.TemporaryDirectory(prefix="k18-fault-smoke-") as directory:
        command = _stage_and_command(efi, kernel, qemu, firmware_code,
                                     firmware_vars, directory)
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            output = bytearray()
            pending = b""
            seen = 0
            record_complete = False
            got_output = False
            output_deadline = time.monotonic() + startup_timeout
            halt_deadline = None
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                try:
                    while True:
                        if record_complete:
                            remaining = halt_deadline - time.monotonic()
                            events = selector.select(max(0.0, remaining))
                            if events:
                                chunk = os.read(process.stdout.fileno(), 4096)
                                if chunk:
                                    raise RuntimeError("serial output continued after the terminal fault record")
                                raise RuntimeError("QEMU closed serial output during the halt observation")
                            if process.poll() is not None:
                                raise RuntimeError(f"QEMU exited ({process.returncode}) after the fault record")
                            if time.monotonic() >= halt_deadline:
                                # Drain anything already queued at the exact observation boundary.
                                if selector.select(0):
                                    os.read(process.stdout.fileno(), 4096)
                                    raise RuntimeError("serial output closed or arrived at the halt observation cutoff")
                                if process.poll() is not None:
                                    raise RuntimeError(f"QEMU exited ({process.returncode}) at the halt cutoff")
                                return bytes(output)
                            continue

                        remaining = output_deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            missing = ", ".join(m.decode() for m in MARKERS[seen:])
                            raise RuntimeError(f"QEMU timed out before terminal record; missing: {missing}")
                        capacity = OUTPUT_LIMIT - len(output)
                        chunk = os.read(process.stdout.fileno(), min(4096, capacity + 1))
                        if not chunk:
                            raise RuntimeError("QEMU exited or closed output before the terminal record")
                        if not got_output:
                            got_output = True
                            output_deadline = time.monotonic() + output_timeout
                        if len(chunk) > capacity:
                            raise RuntimeError(f"QEMU exceeded the {OUTPUT_LIMIT}-byte output limit")
                        output.extend(chunk)
                        clean = harness.TERMINAL_ESCAPE.sub(b"", chunk)
                        parts = (pending + clean).split(b"\n")
                        pending = parts.pop()
                        for raw_line in parts:
                            line = raw_line.removesuffix(b"\r")
                            if line in FORBIDDEN:
                                raise RuntimeError(f"QEMU emitted forbidden success marker: {line.decode()}")
                            if line in MARKERS:
                                if seen >= len(MARKERS) or line != MARKERS[seen]:
                                    raise RuntimeError(f"QEMU marker out of order: {line.decode()}")
                                seen += 1
                        clean_output = harness.TERMINAL_ESCAPE.sub(b"", bytes(output))
                        complete = _record_if_complete(clean_output) if seen == len(MARKERS) else None
                        if complete is not None:
                            verify_fault_record(clean_output, kernel)
                            record_complete = True
                            halt_deadline = time.monotonic() + halt_observation
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()


def boot_qmp(efi, kernel, qemu, firmware_code, firmware_vars, startup_timeout,
             output_timeout, halt_observation=3.0):
    """Read the strict-profile terminal record from RAM without post-EBS UART."""
    import socket
    from types import SimpleNamespace

    if __package__:
        from . import qemu_platform_smoke as platform
    else:
        import qemu_platform_smoke as platform

    kernel = Path(kernel).resolve()
    layout = check_kernel_elf(kernel)
    record_symbol = platform.elf_symbol(kernel, "k18_fault_record")
    args = SimpleNamespace(efi=Path(efi).resolve(), kernel=kernel, qemu=qemu,
                           firmware_code=Path(firmware_code),
                           firmware_vars=Path(firmware_vars))
    serial = bytearray()
    seen = 0
    qmp = None
    connection = None
    record_address = None
    kernel_base = None
    record_complete = False
    pending_fault_fields = None
    pending_pc = None
    record_serial_offset = None
    pc_snapshot = None
    fault_fields = None
    overall_deadline = time.monotonic() + startup_timeout
    output_deadline = None
    halt_deadline = None

    with platform.qemu_session(args) as (process, directory):
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            try:
                while True:
                    now = time.monotonic()
                    if (pending_fault_fields is not None and not record_complete
                            and pre_fault_lines_drained(bytes(serial))):
                        record_complete = True
                        fault_fields = pending_fault_fields
                        pc_snapshot = pending_pc
                        record_serial_offset = len(serial)
                        halt_deadline = now + halt_observation
                    if record_complete:
                        remaining = halt_deadline - now
                        ready = selector.select(max(0.0, remaining))
                        if ready:
                            observed_offset = len(serial)
                            chunk = os.read(process.stdout.fileno(), 4096)
                            if chunk:
                                serial.extend(chunk)
                                raise RuntimeError(
                                    f"serial output continued after the QMP fault record "
                                    f"at byte offset {observed_offset} "
                                    f"(silence boundary {record_serial_offset}); "
                                    f"raw={chunk[:128]!r}; prior={bytes(serial[:-len(chunk)])[-200:]!r}")
                            raise RuntimeError("QEMU closed serial output during the terminal halt")
                        if process.poll() is not None:
                            raise RuntimeError(f"QEMU exited ({process.returncode}) after the QMP fault record")
                        if time.monotonic() >= halt_deadline:
                            if selector.select(0):
                                raise RuntimeError(
                                    f"serial output arrived at halt cutoff after byte offset "
                                    f"{record_serial_offset}; tail={bytes(serial[-200:])!r}")
                            if process.poll() is not None:
                                raise RuntimeError(f"QEMU exited ({process.returncode}) at the halt cutoff")
                            qmp.deadline = time.monotonic() + 2.0
                            final_registers = qmp.hmp("info registers")
                            final_match = re.search(r"\bPC=([0-9a-fA-F]{16})\b", final_registers)
                            if final_match is None:
                                raise RuntimeError("QMP final CPU snapshot has no PC")
                            final_pc = int(final_match.group(1), 16)
                            if not kernel_base <= final_pc < kernel_base + layout.load_span:
                                raise RuntimeError("QMP terminal CPU left the loaded kernel during halt")
                            if final_pc != pc_snapshot:
                                raise RuntimeError("QMP terminal CPU PC changed during the stable halt window")
                            return {"serial": bytes(serial), "record": fault_fields,
                                    "record_address": record_address,
                                    "initial_pc": pc_snapshot, "final_pc": final_pc,
                                    "silent_seconds": halt_observation}
                        continue

                    deadline = output_deadline or overall_deadline
                    if now >= deadline:
                        if seen < 2:
                            missing = ", ".join(marker.decode() for marker in MARKERS[:2][seen:])
                            raise RuntimeError(f"QEMU timed out before boot-info markers: {missing}")
                        raise RuntimeError("QEMU timed out before QMP terminal RAM record")
                    ready = selector.select(min(0.05, deadline - now))
                    if ready:
                        chunk = os.read(process.stdout.fileno(), 4096)
                        if not chunk:
                            raise RuntimeError("QEMU exited or closed serial output before the QMP fault record")
                        serial.extend(chunk)
                        if len(serial) > OUTPUT_LIMIT:
                            raise RuntimeError(f"QEMU exceeded the {OUTPUT_LIMIT}-byte output limit")
                        if output_deadline is None:
                            output_deadline = time.monotonic() + output_timeout
                        clean = harness.TERMINAL_ESCAPE.sub(b"", bytes(serial))
                        if any(marker in clean for marker in FORBIDDEN):
                            raise RuntimeError("QEMU reached the normal serial continuation in a fault test")
                        lines = clean.splitlines()
                        while seen < 2 and MARKERS[seen] in lines:
                            seen += 1
                        if any(marker in lines for marker in MARKERS[:2][seen:]):
                            raise RuntimeError("QEMU entry/vector markers arrived out of order")
                    if seen < 2:
                        continue

                    # QMP may expose the terminal record before the final UART
                    # LF from the already-written vectors marker reaches stdout.
                    # Drain both complete pre-fault lines before beginning the
                    # post-record silence window.
                    if pending_fault_fields is not None:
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

                    # Refresh the command deadline for every bounded poll.
                    qmp.deadline = min(time.monotonic() + 2.0, deadline)
                    registers = qmp.hmp("info registers")
                    if record_address is None:
                        match = re.search(r"\bX19=([0-9a-fA-F]{16})\b", registers)
                        if not match:
                            continue
                        boot_info_address = int(match.group(1), 16)
                        if (boot_info_address < QEMU_RAM_BASE
                                or boot_info_address > QEMU_RAM_END - BOOT_INFO_BYTES
                                or boot_info_address & 7):
                            raise RuntimeError("QMP x19 is not an aligned boot-info pointer in RAM")
                        boot_info = qmp.read_physical(directory, boot_info_address,
                                                      BOOT_INFO_BYTES, "fault-boot-info.bin")
                        record_address = fault_record_address(
                            registers, boot_info, record_symbol=record_symbol,
                            load_min=layout.load_min_vaddr, load_span=layout.load_span)
                        kernel_base, = struct.unpack_from("<Q", boot_info, 64)
                    qmp.deadline = min(time.monotonic() + 2.0, deadline)
                    record = qmp.read_physical(directory, record_address, 48,
                                               "fault-record.bin")
                    magic, = struct.unpack_from("<Q", record)
                    if magic != FAULT_RECORD_MAGIC:
                        continue
                    pending_fault_fields = verify_qmp_fault_evidence(
                        serial, record, kernel, kernel_base=kernel_base)
                    pc_match = re.search(r"\bPC=([0-9a-fA-F]{16})\b", registers)
                    if pc_match:
                        pending_pc = int(pc_match.group(1), 16)
                    if pending_pc is None:
                        raise RuntimeError("QMP fault CPU snapshot has no PC")
                    if not kernel_base <= pending_pc < kernel_base + layout.load_span:
                        raise RuntimeError("QMP terminal CPU is outside the loaded kernel after the fault")
            finally:
                if connection is not None:
                    connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True,
                        help="path to the separate fault-test kernel ELF")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=harness.positive_seconds, default=30)
    parser.add_argument("--output-timeout", type=harness.positive_seconds, default=30,
                        help="seconds allowed to reach the complete fault record")
    parser.add_argument("--halt-observation", type=harness.positive_seconds, default=3,
                        help="seconds QEMU must remain alive with no further serial output")
    args = parser.parse_args()
    try:
        evidence = boot_qmp(args.efi, args.kernel, args.qemu, args.firmware_code,
                            args.firmware_vars, args.startup_timeout, args.output_timeout,
                            args.halt_observation)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(harness.TERMINAL_ESCAPE.sub(b"", evidence["serial"]))
    record = evidence["record"]
    print(f"QMP RAM fault record: PASS; pa=0x{evidence['record_address']:016x}; "
          f"vector={record['vector']} ESR=0x{record['esr']:016x} "
          f"ELR=0x{record['elr']:016x} FAR=0x{record['far']:016x} "
          f"SPSR=0x{record['spsr']:016x}; "
          f"halt=alive/silent {evidence['silent_seconds']:.1f}s; "
          f"PC 0x{evidence['initial_pc']:016x}->0x{evidence['final_pc']:016x}")


if __name__ == "__main__":
    main()
