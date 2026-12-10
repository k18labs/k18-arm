#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise authenticated secondary worker assignment and delayed enable."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

if __package__:
    from .qemu_asm_smoke import read_boot_output
    from .qemu_platform_smoke import QMP, elf_symbol, qemu_session
else:
    from qemu_asm_smoke import read_boot_output
    from qemu_platform_smoke import QMP, elf_symbol, qemu_session

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tools/phase2-build/smp-worker-assignment-test.json"
PAGE_MASK = (1 << 48) - 4096
CPU_BYTES = 128
CPU_HEADER = 64
CPU_ONLINE = 3
CPU_FAILED = 4
CPU_TLS_CAPS = 7
ASSIGN_TAG = 0x4B180000
SCHED_BYTES = 1728
PASS_MARKER = b"K18 SMP worker assignment pass"
FAIL_MARKERS = (
    b"K18 SMP worker assignment fail",
    b"K18 ARM terminal fault",
    b"K18 ARM diagnostic UART ready",
)


def relocation_from_pc(pc: int, test_park: int,
                       fault_park: int) -> tuple[int, int]:
    """Match PC exactly to a linked WFE loop; return base and loop offset."""
    for anchor in (test_park, fault_park):
        for instruction_offset in (0, 4):
            delta = pc - anchor - instruction_offset
            if delta >= 0 and delta & 0xFFF == 0:
                return delta, instruction_offset
    raise RuntimeError(f"CPU0 PC is not at a known park loop: {pc:#x}")


def wait_for_relocation(qmp: QMP, directory: Path, test_park: int,
                        fault_park: int, timeout: float = 5.0) -> tuple[int, int]:
    deadline = time.monotonic() + timeout
    last_pc = 0
    last_error = "not at a park loop"
    while time.monotonic() < deadline:
        last_pc = live_registers(qmp, 0)["PC"]
        try:
            delta, offset = relocation_from_pc(last_pc, test_park, fault_park)
            code = qmp.read_physical(directory, last_pc,
                                     8 if offset == 0 else 4,
                                     "assignment-park-code.bin")
            expected = (struct.pack("<II", 0xD503205F, 0x17FFFFFF)
                        if offset == 0 else struct.pack("<I", 0x17FFFFFF))
            if code == expected:
                return delta, offset
            last_error = f"park instruction mismatch: {code.hex()}"
        except (RuntimeError, OSError) as error:
            last_error = str(error)
        time.sleep(0.01)
    raise RuntimeError(f"CPU0 did not reach a validated park loop: PC={last_pc:#x}; "
                       f"{last_error}")


def live_registers(qmp: QMP, cpu: int) -> dict[str, int]:
    output = qmp.command("human-monitor-command", **{
        "command-line": "info registers", "cpu-index": cpu,
    })
    return {name: int(value, 16) for name, value in
            re.findall(r"\b(PC|SP|X29)=([A-Fa-f0-9]+)", output)}


def symbolize(kernel: Path, runtime_address: int, relocation: int) -> str:
    offset = runtime_address - relocation
    result = subprocess.run(["llvm-nm", "-n", str(kernel)], check=True,
                            capture_output=True, text=True)
    symbols = []
    for line in result.stdout.splitlines():
        match = re.match(r"^([0-9a-fA-F]+)\s+\w\s+(\S+)$", line)
        if match:
            symbols.append((int(match.group(1), 16), match.group(2)))
    previous = [item for item in symbols if item[0] <= offset]
    following = [item for item in symbols if item[0] > offset]
    near = max(previous) if previous else None
    next_symbol = min(following) if following else None
    return (f"ELF_ELR={offset:#x}, nearest={near}, next={next_symbol}")


def build_variant(base: dict, out: Path, assignment_case: int, start_case: int) -> None:
    manifest = dict(base)
    defines = []
    for value in base["defines"]:
        if value.startswith("K18_SMP_ASSIGN_TEST="):
            value = f"K18_SMP_ASSIGN_TEST={assignment_case}"
        elif value.startswith("K18_SMP_START_TEST="):
            value = f"K18_SMP_START_TEST={start_case}"
        defines.append(value)
    manifest["defines"] = defines
    path = out / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run([
        sys.executable, "tools/build_phase2_variant.py", "--manifest", str(path),
        "--out", str(out / "image"),
    ], check=True, cwd=ROOT)


def build_isolation_variant(base: dict, out: Path, variant: str) -> None:
    manifest = dict(base)
    defines = list(base["defines"])
    if variant in ("A", "B"):
        defines = [value for value in defines
                   if not value.startswith("K18_SMP_ASSIGN_TEST=")]
    if variant == "A":
        defines = [value for value in defines
                   if not value.startswith("K18_SMP_WORKER_ASSIGNMENT=")]
    if variant in ("A", "B"):
        manifest["kernel_sources"] = [
            *manifest["kernel_sources"], "test/smp_worker_assignment_stubs.S",
        ]
    manifest["defines"] = defines
    path = out / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    subprocess.run([
        sys.executable, "tools/build_phase2_variant.py", "--manifest", str(path),
        "--out", str(out / "image"),
    ], check=True, cwd=ROOT)


def run_isolation_variant(args, variant: str) -> None:
    base = json.loads(MANIFEST.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix=f"smp-assignment-{variant.lower()}-",
                                     dir=ROOT / "build/phase2") as temp:
        out = Path(temp)
        build_isolation_variant(base, out, variant)
        image = out / "image"
        args.efi = image / "BOOTAA64.EFI"
        args.kernel = image / "KERNEL.ELF"
        marker = (b"K18 SMP worker assignment pass" if variant == "C" else
                  b"K18 SMP startup fixture done")
        with qemu_session(args, machine="virt-10.2,acpi=off", smp_cpus=2,
                          cpu="neoverse-n2") as (proc, _directory):
            read_boot_output(proc, 20, 30, expected_markers=(marker,),
                             forbidden_markers=FAIL_MARKERS)
        print(f"PASS isolation {variant}: marker {marker.decode()}", flush=True)


def verify_live(qmp: QMP, directory: Path, kernel: Path, cpus: int,
                assignment_case: int) -> None:
    names = (
        "k18_smp_test_result", "k18_smp_state", "k18_smp_worker_sched_states",
        "k18_smp_test_sched_waiting", "k18_smp_test_worker_steps",
        "k18_smp_worker_reject_park", "k18_smp_test_park", "k18_fault_park",
    )
    symbols = {name: elf_symbol(kernel, name) for name in names}
    delta, _park_offset = wait_for_relocation(
        qmp, directory, symbols["k18_smp_test_park"], symbols["k18_fault_park"]
    )
    if delta & 0xFFF:
        raise RuntimeError(f"unexpected kernel relocation delta {delta:#x}")
    if delta % 4096:
        raise RuntimeError(f"unexpected kernel relocation delta {delta:#x}")

    def read(name: str, size: int) -> bytes:
        return qmp.read_physical(directory, delta + symbols[name], size, name + ".bin")

    state = read("k18_smp_state", CPU_HEADER + 8 * CPU_BYTES)
    reported_cpus, boot_slot = struct.unpack_from("<II", state, 16)
    if (reported_cpus, boot_slot) != (cpus, 0):
        raise RuntimeError(f"unexpected SMP topology {(reported_cpus, boot_slot)}")
    waiting, = struct.unpack("<I", read("k18_smp_test_sched_waiting", 4))
    steps = struct.unpack("<8I", read("k18_smp_test_worker_steps", 32))
    scheduler = read("k18_smp_worker_sched_states", 8 * SCHED_BYTES)

    if assignment_case == 2:
        row = state[CPU_HEADER + CPU_BYTES:CPU_HEADER + 2 * CPU_BYTES]
        cpu_state, = struct.unpack_from("<I", row, 8)
        capabilities, = struct.unpack_from("<I", row, 88)
        if cpu_state != CPU_FAILED or capabilities != 0 or steps[1] != 0:
            raise RuntimeError("corrupt assignment did not revoke eligibility and park")
        regs = live_registers(qmp, 1)
        if regs["PC"] not in (delta + symbols["k18_smp_worker_reject_park"],
                               delta + symbols["k18_smp_worker_reject_park"] + 4):
            raise RuntimeError(f"failed worker did not reach fail park: {regs}")
        return

    if assignment_case == 3:
        # Affinity 2 is deliberately RNDR-ineligible by the fixture; after
        # boot-row remapping it is logical slot 2 on the strict virt profile.
        row2 = state[CPU_HEADER + 2 * CPU_BYTES:CPU_HEADER + 3 * CPU_BYTES]
        status2, = struct.unpack_from("<I", row2, 8)
        caps2, = struct.unpack_from("<I", row2, 88)
        assign2, = struct.unpack_from("<I", row2, 124)
        if status2 != CPU_ONLINE or caps2 != 0 or assign2 != 0:
            raise RuntimeError("ineligible CPU received a worker assignment")
        assigned_slots = (1,)
    else:
        assigned_slots = () if cpus == 1 else (1,) if cpus < 4 else (1, 2)

    required_wait = sum(1 << slot for slot in assigned_slots)
    if waiting & required_wait != required_wait:
        raise RuntimeError(f"assigned CPUs did not wait behind the closed gate: {waiting:#x}")
    for slot in assigned_slots:
        row = state[CPU_HEADER + slot * CPU_BYTES:CPU_HEADER + (slot + 1) * CPU_BYTES]
        status, = struct.unpack_from("<I", row, 8)
        capabilities, = struct.unpack_from("<I", row, 88)
        assignment, = struct.unpack_from("<I", row, 124)
        expected_worker = slot - 1
        if status != CPU_ONLINE or capabilities & CPU_TLS_CAPS != CPU_TLS_CAPS:
            raise RuntimeError(f"CPU {slot} was not online and TLS-capable")
        if assignment != ASSIGN_TAG | (expected_worker + 1):
            raise RuntimeError(f"CPU {slot} has an invalid assignment token {assignment:#x}")
        gate, = struct.unpack_from("<I", scheduler, slot * SCHED_BYTES)
        worker_magic, = struct.unpack_from("<Q", scheduler,
                                           slot * SCHED_BYTES + 64)
        if gate != 1 or worker_magic == 0 or steps[slot] == 0:
            raise RuntimeError(f"CPU {slot} did not run after delayed enable")

    for slot in range(1, cpus):
        if slot in assigned_slots:
            continue
        row = state[CPU_HEADER + slot * CPU_BYTES:CPU_HEADER + (slot + 1) * CPU_BYTES]
        status, = struct.unpack_from("<I", row, 8)
        assignment, = struct.unpack_from("<I", row, 124)
        if status != CPU_ONLINE or assignment != 0 or steps[slot] != 0:
            raise RuntimeError(f"unassigned CPU {slot} did not remain parked")


def run_case(args, *, cpus: int, assignment_case: int, start_case: int,
             expected_marker: bytes) -> None:
    base = json.loads(MANIFEST.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="smp-worker-assignment-",
                                     dir=ROOT / "build/phase2") as temp:
        out = Path(temp)
        build_variant(base, out, assignment_case, start_case)
        image = out / "image"
        args.efi = image / "BOOTAA64.EFI"
        args.kernel = image / "KERNEL.ELF"
        with qemu_session(args, machine="virt-10.2,acpi=off", smp_cpus=cpus,
                          cpu="neoverse-n2") as (proc, directory):
            try:
                read_boot_output(proc, 20, 30, expected_markers=(expected_marker,),
                                 forbidden_markers=FAIL_MARKERS)
            except RuntimeError as error:
                diagnostic = b""
                if "terminal fault" in str(error):
                    try:
                        diagnostic = read_boot_output(
                            proc, 1, 3, expected_markers=(), forbidden_markers=(),
                            require_halt=True,
                        )
                    except RuntimeError as tail_error:
                        diagnostic = str(tail_error).encode("utf-8", errors="replace")
                try:
                    with socket.socket(socket.AF_UNIX) as connection:
                        connection.connect(str(directory / "qmp.sock"))
                        qmp = QMP(connection, time.monotonic() + 5)
                        test_park = elf_symbol(args.kernel, "k18_smp_test_park")
                        fault_park = elf_symbol(args.kernel, "k18_fault_park")
                        state_symbol = elf_symbol(args.kernel, "k18_smp_state")
                        fault_symbol = elf_symbol(args.kernel, "k18_fault_record")
                        waiting_symbol = elf_symbol(args.kernel, "k18_smp_test_sched_waiting")
                        scheduler_symbol = elf_symbol(args.kernel, "k18_smp_worker_sched_states")
                        steps_symbol = elf_symbol(args.kernel, "k18_smp_test_worker_steps")
                        stage_symbol = elf_symbol(
                            args.kernel, "k18_smp_test_assignment_failure_stage"
                        )
                        delta, park_offset = wait_for_relocation(
                            qmp, directory, test_park, fault_park
                        )
                        live = live_registers(qmp, 0)
                        if delta & 0xFFF:
                            raise RuntimeError(f"unexpected kernel relocation delta {delta:#x}")
                        state = qmp.read_physical(
                            directory, delta + state_symbol, CPU_HEADER + 8 * CPU_BYTES,
                            "assignment-failure-state.bin",
                        )
                        details = []
                        statuses = []
                        for slot in range(1, cpus):
                            row = state[CPU_HEADER + slot * CPU_BYTES:
                                        CPU_HEADER + (slot + 1) * CPU_BYTES]
                            status, = struct.unpack_from("<I", row, 8)
                            statuses.append((slot, status))
                            if status == 5:
                                fault, = struct.unpack_from("<Q", row, 80)
                                record = qmp.read_physical(
                                    directory, fault, 104, f"assignment-fault-{slot}.bin"
                                )
                                values = struct.unpack("<13Q", record)
                                details.append((slot, [hex(item) for item in values]))
                        boot_fault = qmp.read_physical(
                            directory, delta + fault_symbol, 104, "assignment-boot-fault.bin"
                        )
                        boot_values = struct.unpack("<13Q", boot_fault)
                        waiting, = struct.unpack("<I", qmp.read_physical(
                            directory, delta + waiting_symbol, 4,
                            "assignment-waiting.bin",
                        ))
                        scheduler = qmp.read_physical(
                            directory, delta + scheduler_symbol, 3 * SCHED_BYTES,
                            "assignment-scheduler.bin",
                        )
                        stage, = struct.unpack("<I", qmp.read_physical(
                            directory, delta + stage_symbol, 4,
                            "assignment-stage.bin",
                        ))
                        ap_registers = live_registers(qmp, 1) if cpus > 1 else {}
                        worker_steps = struct.unpack("<8I", qmp.read_physical(
                            directory, delta + steps_symbol, 32,
                            "assignment-worker-steps.bin",
                        ))
                        ap_symbol_detail = (symbolize(
                            args.kernel, ap_registers["PC"], delta
                        ) if ap_registers else "")
                        api_status = None
                        if assignment_case == 4:
                            api_symbols = (
                                elf_symbol(args.kernel, "k18_smp_test_secondary_assign_status"),
                                elf_symbol(args.kernel, "k18_smp_test_secondary_enable_status"),
                            )
                            api_status = tuple(struct.unpack("<I", qmp.read_physical(
                                directory, delta + symbol, 4,
                                f"assignment-api-status-{index}.bin",
                            ))[0] for index, symbol in enumerate(api_symbols))
                        row_state = []
                        for slot in range(1, min(cpus, 3)):
                            row = state[CPU_HEADER + slot * CPU_BYTES:
                                        CPU_HEADER + (slot + 1) * CPU_BYTES]
                            row_state.append((slot,
                                              struct.unpack_from("<I", row, 8)[0],
                                              struct.unpack_from("<I", row, 88)[0],
                                              struct.unpack_from("<I", row, 124)[0]))
                        gates = tuple(struct.unpack_from(
                            "<I", scheduler, slot * SCHED_BYTES
                        )[0] for slot in range(3))
                        symbol_detail = symbolize(args.kernel, boot_values[3], delta)
                        raise RuntimeError(
                            f"assignment QEMU fault records: AP={details}, statuses={statuses}, "
                            f"boot={[hex(item) for item in boot_values]}, "
                            f"wait_mask={waiting:#x},stage={stage},"
                            f"rows={row_state},gates={gates},"
                            f"worker_steps={worker_steps},api_status={api_status},"
                            f"ap_regs={ap_registers},ap_symbol={ap_symbol_detail}, "
                            f"{symbol_detail}, "
                            f"anchor=pc:{live['PC']:#x},delta:{delta:#x},"
                            f"park_offset:{park_offset}, "
                            f"UART tail={diagnostic.decode('utf-8', errors='replace')}"
                        ) from error
                except RuntimeError as detail_error:
                    raise RuntimeError(f"{error}; {detail_error}") from error
                raise
            with socket.socket(socket.AF_UNIX) as connection:
                connection.connect(str(directory / "qmp.sock"))
                qmp = QMP(connection, time.monotonic() + 12)
                verify_live(qmp, directory, args.kernel, cpus, assignment_case)
    print(f"PASS assignment case {assignment_case} ({cpus} CPUs)", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", default="tools/qemu-profile/qemu-virt-no-acpi")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--case", type=int, choices=(1, 2, 3, 4))
    parser.add_argument("--cpus", type=int, choices=(1, 2, 4, 8))
    parser.add_argument("--isolation", choices=("A", "B", "C"),
                        help="run strict 2-vCPU isolation variant A/B/C")
    args = parser.parse_args()
    (ROOT / "build/phase2").mkdir(parents=True, exist_ok=True)
    if args.isolation:
        run_isolation_variant(args, args.isolation)
        return
    cases = ((1, 0, cpus, PASS_MARKER) for cpus in (1, 2, 4, 8))
    selected = list(cases)
    if args.case in (None, 2):
        selected.append((2, 0, 2, b"K18 SMP worker failure parked"))
    if args.case in (None, 3):
        selected.append((3, 13, 4, PASS_MARKER))
    if args.case in (None, 4):
        selected.append((4, 0, 2, PASS_MARKER))
    if args.case == 1:
        cpu_set = (args.cpus,) if args.cpus else (1, 2, 4, 8)
        selected = [(1, 0, cpus, PASS_MARKER) for cpus in cpu_set]
    elif args.case == 2:
        selected = [(2, 0, 2, b"K18 SMP worker failure parked")]
    elif args.case == 3:
        selected = [(3, 13, 4, PASS_MARKER)]
    elif args.case == 4:
        selected = [(4, 0, 2, PASS_MARKER)]
    for assignment_case, start_case, cpus, marker in selected:
        run_case(args, cpus=cpus, assignment_case=assignment_case,
                 start_case=start_case, expected_marker=marker)


if __name__ == "__main__":
    main()
