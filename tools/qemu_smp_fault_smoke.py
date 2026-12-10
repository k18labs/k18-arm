#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and exercise the production exception vectors on multiple QEMU CPUs."""

import argparse
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time

from qemu_platform_smoke import QMP, elf_symbol


ROOT = Path(__file__).resolve().parent.parent
FAULT_MAGIC = 0x544C55414638314B
FAULT_BUSY = 0x595355424B31384B
FAULT_BYTES = 128
FAULTED = 5
FAILED = 4
PREPARED = 1
ONLINE = 3
GUARD = 0x7FF1000000
SLOT_BYTES = 1 << 21
PAGE_BYTES = 4096
CASES = (
    "worker fault observed by boot CPU, then boot fault",
    "overlapping boot BRK and worker guard fault",
    "unknown full-width affinity",
    "duplicate affinity",
    "out-of-bounds topology count",
    "corrupted alias targeting the boot stack",
    "secondary affinity forged into boot slot",
    "secondary exception before local MMU enablement",
    "swapped affinities for two online workers",
    "recursive fault on an inaccessible exception stack",
    "prepared but inactive secondary",
)


def parked_registers(qmp, cpu, address):
    registers = qmp.command("human-monitor-command", **{
        "command-line": "info registers", "cpu-index": cpu,
    })
    match = re.search(r"\bPC=([0-9a-fA-F]+)\b", registers)
    if match and int(match.group(1), 16) in (address, address + 4):
        return registers
    return None


def verify_record(data, *, slot, fault_pc, interrupted_sp, syndrome, far, inputs):
    (magic, vector, esr, elr, fault_address, spsr, x0, x1, x9, x10, original_sp,
     x19, x20, affinity, handler_sp, padding) = struct.unpack("<16Q", data)
    expected_top = GUARD + slot * SLOT_BYTES + 2 * PAGE_BYTES
    if ((magic, vector, esr, elr, fault_address, spsr & 0x3FF)
            != (FAULT_MAGIC, 4, syndrome, fault_pc, far, 0x3C5)
            or (x0, x1, x19, x20) != inputs
            or original_sp != interrupted_sp or affinity != slot
            or handler_sp != expected_top - 16 or padding):
        raise RuntimeError(f"slot {slot} fault record mismatch: {data.hex()}")
    if slot == 1 and (x9, x10) != (far, 0xC00A):
        raise RuntimeError("worker guard fault lost x9/x10")


def verify_guest(qmp, directory, image, case, serial):
    def read(name, size, offset=0):
        return qmp.read_physical(directory, elf_symbol(image, name) + offset,
                                 size, f"{name}.bin")

    # Fail immediately on the old vector using the boot record for a worker.
    worker_pc = elf_symbol(image, "test_worker_fault" if case == 7 else "test_worker_guard_load")
    records = read("k18_fault_record", 8 * FAULT_BYTES)
    if struct.unpack_from("<Q", records, 24)[0] == worker_pc:
        raise RuntimeError("worker fault overwrote the boot CPU fault record")

    park = elf_symbol(image, "k18_fault_park")
    boot_park = park if case <= 1 else elf_symbol(image, "test_done")
    cpu_count = 3 if case == 8 else 2
    while True:
        boot_registers = parked_registers(qmp, 0, boot_park)
        workers = [parked_registers(qmp, slot, park) for slot in range(1, cpu_count)]
        if boot_registers and all(workers):
            break
        time.sleep(0.01)

    if case > 1 and case != 9:
        for slot, registers in enumerate(workers, 1):
            sp = re.search(r"\bSP=([0-9a-fA-F]+)\b", registers)
            expected_sp = (elf_symbol(image, "worker_stack_top") if case == 7
                           else GUARD + slot * SLOT_BYTES)
            if not sp or int(sp.group(1), 16) != expected_sp:
                raise RuntimeError(f"rejected worker {slot} moved off its interrupted SP")

    records = read("k18_fault_record", 8 * FAULT_BYTES)
    expected_states = [PREPARED] + [ONLINE] * (cpu_count - 1)
    if case <= 1:
        expected_states = [FAULTED, FAULTED]
    elif case in (5, 7, 9):
        expected_states[1] = FAILED
    elif case == 10:
        expected_states[1] = PREPARED
    for slot, expected in enumerate(expected_states):
        row = read("k18_smp_state", 128, 64 + slot * 128)
        state, = struct.unpack_from("<I", row, 8)
        pointer, = struct.unpack_from("<Q", row, 80)
        expected_pointer = elf_symbol(image, "k18_fault_record") + slot * FAULT_BYTES
        if state != expected or pointer != (expected_pointer if case <= 1 else 0):
            raise RuntimeError(f"slot {slot} has unexpected state {state} or pointer {pointer:#x}")
    if case == 9:
        incomplete = bytes(FAULT_BYTES) + struct.pack("<Q", FAULT_BUSY)
        if records[:len(incomplete)] != incomplete or any(records[len(incomplete):]):
            raise RuntimeError("recursive fault exposed a complete or foreign snapshot")
    elif any(records[(2 if case <= 1 else 0) * FAULT_BYTES:]):
        raise RuntimeError("a fault touched an unowned record")

    if case <= 1:
        verify_record(records[:FAULT_BYTES], slot=0, fault_pc=elf_symbol(image, "test_boot_fault"),
                      interrupted_sp=elf_symbol(image, "boot_stack_top"), syndrome=0xF2000123,
                      far=0, inputs=(0xB001, 0xB002, 0xB013, 0xB014))
        verify_record(records[FAULT_BYTES:2 * FAULT_BYTES], slot=1, fault_pc=worker_pc,
                      interrupted_sp=GUARD + SLOT_BYTES, syndrome=0x96000007,
                      far=GUARD + SLOT_BYTES, inputs=(0xC001, 0xC002, 0xC013, 0xC014))
    if case in (0, 5, 7, 9):
        expected_state = FAULTED if case == 0 else FAILED
        if read("test_supervisor_observed", 4) != struct.pack("<I", expected_state):
            raise RuntimeError("boot CPU did not observe the expected terminal worker state")

    for name, inputs in (("boot_exception_stack", (0xB001, 0xB002)),
                         ("worker_exception_stack", (0xC001, 0xC002)),
                         ("worker2_exception_stack", None)):
        stack = read(name, PAGE_BYTES)
        if case <= 1 and inputs:
            if stack[-16:] != struct.pack("<QQ", *inputs):
                raise RuntimeError(f"{name} did not save its own context")
        elif any(stack):
            raise RuntimeError(f"rejected affinity or alias touched {name}")

    output = serial.read_bytes()
    marker_count = output.count(b"K18 ARM terminal fault\r\n")
    if marker_count != (1 if case <= 1 else 0):
        raise RuntimeError(f"unexpected terminal console report count: {marker_count}")
    if case <= 1:
        report = re.search(rb"esr=([0-9a-f]{16})\r\n(?:[^\r]+\r\n){3}x0=([0-9a-f]{16})\r\n",
                           output)
        if not report or tuple(int(field, 16) for field in report.groups()) not in (
            (0xF2000123, 0xB001), (0x96000007, 0xC001),
        ):
            raise RuntimeError("console report does not match either CPU's fault snapshot")


def run_case(args, case, directory):
    image = directory / "smp-fault.elf"
    serial = directory / "serial.log"
    subprocess.run([
        args.clang, "--target=aarch64-none-elf", "-fuse-ld=lld", "-nostdlib",
        "-Wl,--build-id=none", "-Wl,-T,test/net_l2_model.ld", "-Isrc/arm64",
        "-DK18_PHASE2=1", f"-DK18_FAULT_MODEL_CASE={case}",
        "test/smp_fault_model.S", "src/arm64/exception_vectors.S", "src/arm64/pl011_diag.S",
        "-o", str(image),
    ], cwd=ROOT, check=True, timeout=30)
    vectors = elf_symbol(image, "k18_vectors")
    if vectors % 2048 or elf_symbol(image, "k18_vectors_end") != vectors + 2048:
        raise RuntimeError("EL1 vector table is not exactly 2048 bytes with 2048-byte alignment")
    with subprocess.Popen([
        args.qemu, "-machine", "virt", "-cpu", "cortex-a57", "-smp", "3" if case == 8 else "2",
        "-m", "128M",
        "-display", "none", "-serial", f"file:{serial}", "-monitor", "none",
        "-qmp", "unix:qmp.sock,server=on,wait=off",
        "-device", f"loader,file={image},cpu-num=0",
    ], cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        try:
            deadline = time.monotonic() + 10
            with socket.socket(socket.AF_UNIX) as connection:
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(process.stderr.read().decode(errors="replace"))
                    try:
                        connection.connect(str(directory / "qmp.sock"))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if time.monotonic() >= deadline:
                            raise RuntimeError("QEMU did not open the QMP socket") from None
                        time.sleep(0.01)
                qmp = QMP(connection, deadline)
                entered = elf_symbol(image, "test_worker_entered")
                workers = struct.pack("<2I", 1, 1 if case == 8 else 0)
                while qmp.read_physical(directory, entered, len(workers), "entered.bin") != workers:
                    time.sleep(0.01)
                verify_guest(qmp, directory, image, case, serial)
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--case", type=int, choices=range(len(CASES)))
    args = parser.parse_args()
    executable = shutil.which(args.qemu)
    if executable is None:
        parser.error(f"QEMU executable not found: {args.qemu}")
    args.qemu = str(Path(executable).resolve())
    # Use a short socket path outside the repository.
    for case in range(len(CASES)) if args.case is None else (args.case,):
        with tempfile.TemporaryDirectory(prefix="k18-fault-") as temporary:
            run_case(args, case, Path(temporary))
        print(f"QEMU SMP fault case {case}: PASS ({CASES[case]})")


if __name__ == "__main__":
    main()
