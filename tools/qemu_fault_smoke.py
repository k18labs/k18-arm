#!/usr/bin/env python3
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
        output = boot(args.efi, args.kernel, args.qemu, args.firmware_code,
                      args.firmware_vars, args.startup_timeout, args.output_timeout,
                      args.halt_observation)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(harness.TERMINAL_ESCAPE.sub(b"", output))


if __name__ == "__main__":
    main()
