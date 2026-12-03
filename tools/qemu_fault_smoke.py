#!/usr/bin/env python3
"""Boot a fault-test kernel and require a complete terminal record and quiet halt."""

import argparse
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import qemu_asm_smoke as harness
else:
    import qemu_asm_smoke as harness


MARKERS = (
    b"K18 ARM kernel entry v1",
    b"K18 ARM vectors installed",
    b"K18 ARM terminal fault",
)
FORBIDDEN = (b"K18 ARM diagnostic UART ready",)
FIELDS = (b"record", b"vector", b"esr", b"elr", b"far", b"spsr")
FIELD_RE = re.compile(rb"^(record|vector|esr|elr|far|spsr)=([0-9a-f]{16})$")
RECORD_MAGIC = b"544c55414638314b"  # 64-bit little-endian encoding of K18FAULT
OUTPUT_LIMIT = 64 * 1024


def _record_if_complete(output):
    """Return None until all fields arrive; reject malformed or trailing record output."""
    has_line_terminator = output.endswith(b"\n")
    lines = [line.removesuffix(b"\r") for line in output.split(b"\n")]
    if has_line_terminator and lines and lines[-1] == b"":
        lines.pop()  # The writer's final CRLF is framing, not an extra output line.
    try:
        marker_index = lines.index(MARKERS[-1])
    except ValueError:
        return None
    following = lines[marker_index + 1:]
    if len(following) < len(FIELDS):
        return None
    if not has_line_terminator and len(following) == len(FIELDS):
        return None  # The final serial line may be split across pipe reads.
    parsed = []
    for line in following[:len(FIELDS)]:
        match = FIELD_RE.fullmatch(line)
        if not match:
            raise RuntimeError(f"terminal fault record field is malformed or out of order: {line!r}")
        parsed.append((match.group(1), match.group(2)))
    if tuple(name for name, _value in parsed) != FIELDS:
        raise RuntimeError("terminal fault record fields are missing or out of order")
    if any(line for line in following[len(FIELDS):]):
        raise RuntimeError("serial output continued after the terminal fault record")
    if not has_line_terminator:
        return None
    if parsed[0][1] != RECORD_MAGIC:
        raise RuntimeError("terminal fault record magic is invalid")
    if int(parsed[1][1], 16) != 4:
        raise RuntimeError("terminal fault did not use the EL1h synchronous vector")
    syndrome = int(parsed[2][1], 16)
    if syndrome >> 26 != 0x3C or not (syndrome & (1 << 25)) or syndrome & 0xFFFF != 0x18:
        raise RuntimeError("terminal fault ESR does not describe the expected BRK #0x18")
    saved_pstate = int(parsed[5][1], 16)
    if saved_pstate & 0x3FF != 0x3C5:
        raise RuntimeError("saved PSTATE is not masked EL1h")
    return output


def verify_fault_record(output):
    """Require a complete, ordered, fixed-width rendering of the 48-byte record."""
    result = _record_if_complete(output)
    if result is None:
        raise RuntimeError("terminal fault record is incomplete")
    return result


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
