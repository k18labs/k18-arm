#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Bounded QEMU checks for the Phase 2 polled physical counter."""

from __future__ import annotations

import argparse
import json
import os
import re
import selectors
import shutil
import socket
import struct
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
MIN_FREQUENCY_HZ = 1_000_000
MAX_FREQUENCY_HZ = 10_000_000_000
HALF_COUNTER_RANGE = 1 << 63
COUNTER_MASK = (1 << 64) - 1
CLOCK_RESULT_MAGIC = int.from_bytes(b"K18CLK1\0", "little")
CLOCK_RESULT_VERSION = 1
CLOCK_RESULT_BYTES = 160
CLOCK_MAX_SAMPLES = 16
DAIF_MASK_BITS = 0x3C0
CLOCK_POINTER_RE = re.compile(rb"K18 CLOCK PTR ([0-9a-f]{16})")


def valid_frequency(value: int) -> bool:
    """Return whether a CNTFRQ value is in the supported inclusive range."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and MIN_FREQUENCY_HZ <= value <= MAX_FREQUENCY_HZ)


def validate_clock_profile(record: dict, profile: str) -> None:
    """Require the VHE-capable QEMU launcher to expose the VH feature."""
    if profile == "vhe" and record.get("vhe_supported", 0) == 0:
        raise ValueError("VHE CPU profile did not report ID_AA64MMFR1_EL1.VH")


def elapsed_ticks(start: int, end: int) -> int:
    """Compute unsigned modulo-2^64 elapsed ticks, rejecting ambiguous spans."""
    if (not isinstance(start, int) or not isinstance(end, int)
            or isinstance(start, bool) or isinstance(end, bool)
            or not 0 <= start <= COUNTER_MASK or not 0 <= end <= COUNTER_MASK):
        raise ValueError("counter values must be unsigned 64-bit integers")
    delta = (end - start) & COUNTER_MASK
    if delta >= HALF_COUNTER_RANGE:
        raise ValueError("counter regressed or interval reaches half range")
    return delta


def evaluate_deadline(start: int, samples: list[int],
                      timeout_ticks: int, max_iterations: int) -> str:
    """Classify a bounded polling sample sequence for test and host fixtures."""
    if (not isinstance(timeout_ticks, int) or timeout_ticks <= 0
            or timeout_ticks >= HALF_COUNTER_RANGE):
        raise ValueError("deadline interval must be positive and below half range")
    if not isinstance(max_iterations, int) or max_iterations <= 0:
        raise ValueError("outer iteration bound must be positive")
    deltas = [elapsed_ticks(start, sample) for sample in samples]
    if any(delta >= timeout_ticks for delta in deltas):
        return "elapsed"
    if deltas and all(delta == 0 for delta in deltas):
        return "stalled"
    if len(samples) >= max_iterations:
        return "outer_timeout"
    return "pending"


def decode_clock_result(data: bytes) -> dict:
    """Decode and validate the fixed 160-byte guest clock result record."""
    if len(data) != CLOCK_RESULT_BYTES:
        raise ValueError("clock result size must be exactly 160 bytes")
    (magic, version, status, source_el, frequency, before, after,
     elapsed) = struct.unpack_from("<8Q", data, 0)
    (cnthctl, target_el, daif, sample_count) = struct.unpack_from("<4Q", data, 64)
    (pre_frequency, deadline_delta, deadline_budget,
     deadline_result) = struct.unpack_from("<4Q", data, 96)
    hcr_el2, id_aa64mmfr1_el1 = struct.unpack_from("<2Q", data, 128)
    event_elapsed, event_limit = struct.unpack_from("<2Q", data, 144)
    if magic != CLOCK_RESULT_MAGIC:
        raise ValueError("clock result magic mismatch")
    if version != CLOCK_RESULT_VERSION:
        raise ValueError("clock result version mismatch")
    if status != 1:
        raise ValueError("clock result status is not success")
    if source_el not in (1, 2):
        raise ValueError("clock result source EL is invalid")
    if target_el != 1:
        raise ValueError("clock result target EL is not 1")
    if not valid_frequency(frequency):
        raise ValueError("clock result frequency is outside the supported range")
    if not 2 <= sample_count <= CLOCK_MAX_SAMPLES:
        raise ValueError("clock result sample count is invalid")
    if daif & DAIF_MASK_BITS != DAIF_MASK_BITS:
        raise ValueError("clock result DAIF is not fully masked")
    if source_el == 2 and not (cnthctl & 1):
        raise ValueError("EL2 result lacks CNTHCTL_EL2.EL1PCTEN")
    if source_el == 2 and hcr_el2 != (1 << 31):
        raise ValueError("EL2 result HCR_EL2 is not exactly normalized to RW")
    if source_el == 1 and hcr_el2 != 0:
        raise ValueError("EL1-source result unexpectedly contains an HCR_EL2 snapshot")
    if pre_frequency != frequency or not valid_frequency(pre_frequency):
        raise ValueError("pre/post counter frequencies differ or are invalid")
    if not 0 < deadline_budget < HALF_COUNTER_RANGE:
        raise ValueError("clock result deadline budget is invalid")
    if (not 0 < deadline_delta < HALF_COUNTER_RANGE
            or deadline_result != 1 or deadline_delta < deadline_budget):
        raise ValueError("clock result deadline did not expire after its budget")
    measured = elapsed_ticks(before, after)
    if measured != elapsed or measured == 0:
        raise ValueError("clock result elapsed sample is inconsistent")
    if bool(event_elapsed) != bool(event_limit):
        raise ValueError("clock event-stream result is incomplete")
    if event_elapsed and (event_limit != 131072 or event_elapsed > event_limit):
        raise ValueError("clock event-stream wake exceeds its fixed bound")
    return {
        "magic": magic, "version": version, "status": status,
        "source_el": source_el, "target_el": target_el,
        "frequency": frequency, "sample_before": before,
        "sample_after": after, "elapsed_ticks": elapsed,
        "cnthctl": cnthctl, "daif": daif,
        "sample_count": sample_count,
        "pre_frequency": pre_frequency,
        "deadline_delta": deadline_delta,
        "deadline_budget": deadline_budget,
        "deadline_result": deadline_result,
        "hcr_el2": hcr_el2,
        "id_aa64mmfr1_el1": id_aa64mmfr1_el1,
        "vhe_supported": (id_aa64mmfr1_el1 >> 8) & 0xF,
        "event_stream_elapsed": event_elapsed,
        "event_stream_limit": event_limit,
    }


def audit_el2_counter_permission(source: str) -> list[str]:
    """Check EL1PCTEN is the only CNTHCTL bit changed before EL2 ERET."""
    errors = []
    start = source.find(".Lfrom_el2:")
    end = source.find(".Lscrub:", start + 1) if start >= 0 else -1
    if start < 0 or end < 0:
        return ["EL2 handoff block is missing"]
    block = source[start:end]
    read = block.find("mrs     x12, CNTHCTL_EL2")
    set_bit = block.find("orr     x12, x12, #1", read + 1)
    write = block.find("msr     CNTHCTL_EL2, x12", set_bit + 1)
    elr = block.find("msr     ELR_EL2", write + 1)
    spsr = block.find("msr     SPSR_EL2", write + 1)
    if min(read, set_bit, write, elr, spsr) < 0:
        errors.append("EL1PCTEN read/set/write must precede EL2 return state")
    elif not (read < set_bit < write < elr < spsr):
        errors.append("EL1PCTEN must be set before ELR_EL2/SPSR_EL2")
    if "orr     x12, x12, #2" in block or "orr     x12, x12, #3" in block:
        errors.append("EL1PCEN must not be enabled as a substitute")
    if block.count("msr     CNTHCTL_EL2, x12") != 1:
        errors.append("CNTHCTL_EL2 must be written exactly once in handoff")
    if "eret" not in source[end:]:
        errors.append("EL2 handoff ERET is missing")
    return errors


def audit_clock_register_accesses(source: str) -> list[str]:
    """Keep the production clock read-only: frequency and physical counter."""
    import re

    errors = []
    allowed = {"CNTFRQ_EL0", "CNTPCT_EL0"}
    accesses = re.findall(
        r"(?m)^\s*(mrs|msr)\s+x(?:[0-9]|[12][0-9]|30)\s*,\s*([A-Z][A-Z0-9_]*)\s*(?:\/\/.*)?$",
        source)
    seen = set()
    for operation, register in accesses:
        if operation != "mrs":
            errors.append(f"clock path writes system register {register}")
        if register not in allowed:
            errors.append(f"clock path accesses unsupported system register {register}")
        seen.add(register)
    for register in allowed:
        if register not in seen:
            errors.append(f"clock path does not read {register}")
    if "DAIFClr" in source or "CNTP_TVAL_EL0" in source or "CNTP_CTL_EL0" in source:
        errors.append("clock path must not unmask interrupts or program a timer")
    return errors


def audit_clock_startup_source(source: str) -> list[str]:
    """Check the Phase 2 continuation validates the clock before use."""
    errors = []
    marker = source.find("k18_kernel_after_mmu:")
    if marker < 0:
        return ["post-MMU kernel continuation is missing"]
    block = source[marker:]
    if "#if defined(K18_PHASE2) || defined(K18_CLOCK_TEST)" not in block:
        errors.append("clock initialization must be gated to Phase 2/test builds")
    if "bl      k18_clock_init" not in block:
        errors.append("clock initialization call is missing after MMU enable")
    if "cbnz    x0, .Lpark" not in block:
        errors.append("invalid clock status must park through the terminal failure path")
    if "msr     DAIFClr" in block:
        errors.append("clock startup must keep DAIF masked")
    return errors


def audit_pre_enable_clock_snapshot(source: str) -> list[str]:
    """Require a no-call pre-MMU sample that preserves Task 6 entry registers."""
    try:
        start = source.index("kernel_entry:")
        branch = source.index("b       k18_mmu_test_entry", start)
    except ValueError:
        return ["Task 6 synthetic kernel entry hook is missing"]
    block = source[start:branch]
    errors = []
    for instruction in ("mrs     x12, CNTFRQ_EL0", "mrs     x12, CNTPCT_EL0",
                        "str     x1, [x14, #CLOCK_PRE_CNTHCTL]",
                        "str     x2, [x14, #CLOCK_PRE_HCR_EL2]",
                        "mov     x1, xzr", "mov     x2, xzr",
                        "mov     x12, xzr", "mov     x14, xzr"):
        if instruction not in block:
            errors.append(f"pre-MMU sample hook lacks {instruction}")
    if "bl      " in block or "blr     " in block:
        errors.append("pre-MMU sample hook must not call before Task 6 entry")
    if "str     x0," in block or "mov     x30," in block:
        errors.append("pre-MMU sample hook must preserve x0/x30")
    return errors


def audit_el2_trap_test_path(handoff: str, clock: str) -> list[str]:
    """Check the inaccessible-counter trap capture exists only behind test defines."""
    errors = []
    if "#ifdef K18_CLOCK_TEST_TRAP" not in handoff:
        errors.append("test-only EL2 counter trap path is missing")
    if "msr     VBAR_EL2, x13" not in handoff:
        errors.append("EL2 test vector base is not installed")
    for register in ("ESR_EL2", "ELR_EL2", "FAR_EL2", "SPSR_EL2"):
        if f"mrs     x10, {register}" not in handoff:
            errors.append(f"EL2 test vector does not capture {register}")
    if "adrp    x9, k18_clock_test_el2_record" not in clock:
        errors.append("counter trap path does not seed the RAM record pointer")
    if "mrs     x0, CNTPCT_EL0" not in clock:
        errors.append("counter trap path has no physical-counter access")
    return errors


def positive_seconds(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout must be a number of seconds") from error
    if parsed <= 0:
        raise argparse.ArgumentTypeError("timeout must be positive")
    return parsed


def clock_test_manifest(case: str, profile: str,
                        expected_live_status: int = 3) -> dict:
    """Create the clock test manifest with the selected firmware expectation."""
    case_ids = {"normal": 0, "bad-frequency-zero": 1,
                "bad-frequency-low": 2, "bad-frequency-high": 3,
                "trap-counter": 4}
    if expected_live_status not in (0, 3):
        raise ValueError("expected live status must be 0 or 3")
    if case not in case_ids or profile not in ("el1", "el2", "vhe"):
        raise ValueError("invalid Task 7 case/profile")
    if case == "trap-counter" and profile == "el1":
        raise ValueError("trap-counter requires an EL2-origin profile")
    template = ROOT / "tools/phase2-build/clock-test.json"
    manifest = json.loads(template.read_text(encoding="utf-8"))
    prefixes = ("K18_CLOCK_TEST_CASE=", "K18_CLOCK_TEST_BAD_FREQ=",
                "K18_CLOCK_TEST_TRAP=", "K18_TEST_EL2=",
                "K18_MMU_EXPECT_LIVE_STATUS=")
    defines = [item for item in manifest["defines"]
               if not item.startswith(prefixes)]
    defines.append(f"K18_CLOCK_TEST_CASE={case_ids[case]}")
    if profile in ("el2", "vhe") or case == "trap-counter":
        defines.append("K18_TEST_EL2=1")
    frequencies = {"bad-frequency-zero": 0,
                   "bad-frequency-low": 999_999,
                   "bad-frequency-high": 10_000_000_001}
    if case in frequencies:
        defines.append(f"K18_CLOCK_TEST_BAD_FREQ={frequencies[case]}")
    if case == "trap-counter":
        defines.append("K18_CLOCK_TEST_TRAP=1")
    defines.append(f"K18_MMU_EXPECT_LIVE_STATUS={expected_live_status}")
    manifest["defines"] = defines
    return manifest


def build_test_variant(case: str, profile: str,
                       expected_live_status: int = 3) -> tuple[Path, Path]:
    """Build an isolated clock test image for a negative case or EL2 profile."""
    manifest = clock_test_manifest(case, profile, expected_live_status)
    build_root = ROOT / "build/phase2/generated-task7"
    manifest_dir = build_root / "manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / f"clock-{profile}-{case}.json"
    output = build_root / f"{profile}-{case}"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    command = [sys.executable, str(ROOT / "tools/build_phase2_variant.py"),
               "--manifest", manifest_path.relative_to(ROOT).as_posix(),
               "--out", output.relative_to(ROOT).as_posix()]
    child_environment = os.environ.copy()
    child_environment["LIVE_PROFILE_STATUS"] = str(expected_live_status)
    completed = subprocess.run(command, cwd=ROOT, env=child_environment, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace")
    if completed.returncode:
        raise RuntimeError(f"Task 7 variant build failed: {completed.stdout[-2400:]}")
    return output / "BOOTAA64.EFI", output / "KERNEL.ELF"


def _symbols(kernel: Path, names: tuple[str, ...]) -> dict[str, int]:
    import qemu_platform_smoke as platform
    return {name: platform.elf_symbol(kernel, name) for name in names}


def _derive_kernel_base(qmp, directory: Path, registers: dict[str, int],
                        kernel: Path, load_min: int,
                        symbols: dict[str, int]) -> int | None:
    """Derive image base from a known test record pointer, then boot-info."""
    candidates = (
        ("X19", "k18_clock_test_result", CLOCK_RESULT_MAGIC),
        ("X29", "k18_mmu_test_result", 0x0031554D4D38314B),
    )
    for register, name, magic in candidates:
        pointer = registers.get(register)
        if pointer is None or name not in symbols:
            continue
        base = pointer - symbols[name] + load_min
        if not 0x40000000 <= base < 0x50000000:
            continue
        try:
            actual, = struct.unpack("<Q", qmp.read_physical(
                directory, pointer, 8, f"clock-base-{register.lower()}.bin"))
        except (OSError, RuntimeError, struct.error):
            continue
        if actual == magic:
            return base
    try:
        import qemu_mmu_smoke as mmu
        return mmu._guest_kernel_base(qmp, directory, registers)
    except (OSError, RuntimeError, ValueError):
        return None


def _clock_record_partial(data: bytes) -> dict:
    if len(data) != CLOCK_RESULT_BYTES:
        raise ValueError("clock result size must be exactly 160 bytes")
    (magic, version, status, source_el, frequency, before, after,
     elapsed) = struct.unpack_from("<8Q", data)
    if magic != CLOCK_RESULT_MAGIC or version != CLOCK_RESULT_VERSION:
        raise ValueError("clock test record is missing or has the wrong version")
    cnthctl, target_el, daif, sample_count = struct.unpack_from("<4Q", data, 64)
    injected_frequency, = struct.unpack_from("<Q", data, 112)
    hcr_el2, id_aa64mmfr1_el1 = struct.unpack_from("<2Q", data, 128)
    return {"magic": magic, "version": version, "status": status,
            "source_el": source_el, "frequency": frequency,
            "sample_before": before, "sample_after": after,
            "elapsed_ticks": elapsed, "cnthctl": cnthctl,
            "target_el": target_el, "daif": daif,
            "sample_count": sample_count,
            "injected_frequency": injected_frequency,
            "hcr_el2": hcr_el2,
            "id_aa64mmfr1_el1": id_aa64mmfr1_el1,
            "vhe_supported": (id_aa64mmfr1_el1 >> 8) & 0xF}


def _validate_terminal_clock_fault(data: bytes, *, expected_elr: int) -> dict:
    import qemu_mmu_smoke as mmu
    record = mmu.decode_fault_record(data)
    if record["vector"] != 4 or record["esr_ec"] != 0x3C:
        raise ValueError("invalid frequency did not reach the EL1 BRK terminal path")
    if record["elr"] != expected_elr:
        raise ValueError("invalid frequency terminal ELR differs from the clock trap")
    if record["spsr"] & 0x3CF != 0x3C5:
        raise ValueError("invalid frequency fault was not captured masked at EL1h")
    return record


def _validate_el2_counter_trap(data: bytes, *, expected_elr: int) -> dict:
    import qemu_mmu_smoke as mmu
    record = mmu.decode_fault_record(data)
    if record["vector"] != 8 or record["esr_ec"] != 0x18:
        raise ValueError("CNTPCT_EL0 denial did not trap from EL1 to EL2")
    if record["elr"] != expected_elr:
        raise ValueError("EL2 counter-trap ELR is not the CNTPCT_EL0 read")
    if record["spsr"] & 0x3CF != 0x3C5:
        raise ValueError("EL2 counter trap did not originate from masked EL1h")
    return record


def run_qemu_case(efi: Path, kernel: Path, *, qemu: str, profile: str,
                  firmware_code: Path, firmware_vars: Path,
                  timeout: float, case: str,
                  expected_live_status: int = 3) -> dict:
    """Boot one test image and require QMP clock, mapping, or fault evidence."""
    import qemu_asm_smoke as harness
    import qemu_mmu_smoke as mmu
    import qemu_platform_smoke as platform
    from check_kernel_elf import check_kernel_elf

    source_el = 1 if profile == "el1" else 2
    layout = check_kernel_elf(kernel)
    names = ["k18_clock_test_result", "k18_clock_test_pre_record",
             "k18_mmu_test_result", "k18_mmu_test_boot_info", "k18_fault_record"]
    if case == "trap-counter":
        names.extend(("k18_clock_test_el2_record", "k18_clock_read"))
    if case.startswith("bad-frequency"):
        names.append("k18_clock_failure_trap")
    symbols = _symbols(kernel, tuple(names))
    serial = bytearray()
    seen = 0
    registers = {}
    qmp = None
    connection = None
    kernel_base = None
    live_profile_checked = False
    deadline = time.monotonic() + timeout
    args = argparse.Namespace(efi=efi.resolve(), kernel=kernel.resolve(), qemu=qemu,
                              firmware_code=firmware_code,
                              firmware_vars=firmware_vars)
    with platform.qemu_session(args) as (process, directory):
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            # Connect while firmware is still booting, as Task 6 does; retain
            # that QMP session through the later record read.
            while qmp is None and time.monotonic() < deadline:
                connection = socket.socket(socket.AF_UNIX)
                connection.settimeout(max(0.01, min(0.25, deadline-time.monotonic())))
                try:
                    connection.connect(str(directory / "qmp.sock"))
                    qmp = platform.QMP(connection, deadline)
                    qmp.command("query-status")
                    qmp.hmp("info status")
                except (OSError, RuntimeError):
                    connection.close()
                    connection = None
                    if qmp is not None:
                        qmp = None
                    time.sleep(0.02)
            if qmp is None:
                raise RuntimeError("QMP did not become available during firmware boot")
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited ({process.returncode}) before clock evidence")
                ready = selector.select(min(0.05, max(0.0, deadline-time.monotonic())))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("QEMU closed serial output before clock evidence")
                    serial.extend(chunk)
                    if len(serial) > harness.OUTPUT_LIMIT:
                        raise RuntimeError("QEMU serial output exceeded the bounded buffer")
                    lines = harness.TERMINAL_ESCAPE.sub(b"", serial).splitlines()
                    markers = platform.BOOT_MARKERS
                    while seen < len(markers) and markers[seen] in lines:
                        seen += 1
                    if any(marker in lines for marker in markers[seen:]):
                        raise RuntimeError("QEMU boot markers arrived out of order")
                if seen < len(platform.BOOT_MARKERS):
                    continue
                if source_el == 2 and CLOCK_POINTER_RE.search(serial) is None:
                    try:
                        early_registers, _ = mmu._registers(qmp)
                    except RuntimeError as error:
                        raise RuntimeError(
                            f"{profile.upper()} source profile unavailable probe failed: {error}") from error
                    image_range = mmu._efi_image_range(qmp, directory, early_registers)
                    if mmu.is_el1_efi_return_trap(early_registers, image_range):
                        raise RuntimeError(
                            f"{profile.upper()} source profile unavailable: firmware entered EFI app at EL1")
                if CLOCK_POINTER_RE.search(serial) is None:
                    continue
                if case == "normal" and (b"K18 ARM clock continuation" not in serial
                                          or b"K18 ARM MMU continuation" not in serial):
                    continue
                if case.startswith("bad-frequency") and b"K18 ARM terminal fault" not in serial:
                    continue
                if kernel_base is None:
                    match = CLOCK_POINTER_RE.search(serial)
                    if match is not None:
                        pointer = int(match.group(1), 16)
                        kernel_base = (pointer - symbols["k18_clock_test_result"]
                                       + layout.load_min_vaddr)
                        if not 0x40000000 <= kernel_base < 0x50000000:
                            raise RuntimeError("serial-published clock record pointer is outside RAM")
                        pointed_magic, = struct.unpack("<Q", qmp.read_physical(
                            directory, pointer, 8, "clock-pointer-check.bin"))
                        if pointed_magic != CLOCK_RESULT_MAGIC:
                            raise RuntimeError(
                                f"serial-published physical pointer 0x{pointer:x} has "
                                f"magic 0x{pointed_magic:016x}, expected 0x{CLOCK_RESULT_MAGIC:016x}")
                    if kernel_base is None:
                        continue
                if not live_profile_checked:
                    mmu_address = (kernel_base + symbols["k18_mmu_test_result"]
                                   - layout.load_min_vaddr)
                    mmu_raw = qmp.read_physical(directory, mmu_address,
                                                mmu.TEST_RESULT_BYTES,
                                                "clock-live-profile-result.bin")
                    live_result = mmu.decode_test_result(mmu_raw)
                    mmu.validate_live_fdt_expectation(
                        live_result["live_status"], live_result["live_fdt_address"],
                        live_result["live_fdt_bytes"], expected_live_status)
                    live_profile_checked = True
                clock_address = kernel_base + symbols["k18_clock_test_result"] - layout.load_min_vaddr
                clock_raw = qmp.read_physical(directory, clock_address,
                                              CLOCK_RESULT_BYTES, "clock-result.bin")
                try:
                    partial = _clock_record_partial(clock_raw)
                except ValueError:
                    continue
                if source_el == 2 and partial["source_el"] != 2:
                    raise RuntimeError(
                        f"{profile.upper()} source profile unavailable: firmware entered EFI app at EL1")
                if source_el == 2 and partial["hcr_el2"] != (1 << 31):
                    raise RuntimeError("EL2 partial result HCR_EL2 is not normalized to RW-only")
                validate_clock_profile(partial, profile)
                fault_address = kernel_base + symbols["k18_fault_record"] - layout.load_min_vaddr
                fault_raw = qmp.read_physical(directory, fault_address,
                                              mmu.FAULT_RECORD_BYTES, "clock-fault.bin")
                if case == "trap-counter":
                    trap_address = (kernel_base + symbols["k18_clock_test_el2_record"]
                                    - layout.load_min_vaddr)
                    trap_raw = qmp.read_physical(directory, trap_address,
                                                 mmu.FAULT_RECORD_BYTES, "clock-el2-trap.bin")
                    if trap_raw[:8] == struct.pack("<Q", mmu.FAULT_MAGIC):
                        clock_read_address = (kernel_base + symbols["k18_clock_read"]
                                              - layout.load_min_vaddr + 8)
                        record = _validate_el2_counter_trap(
                            trap_raw, expected_elr=clock_read_address)
                        if partial["source_el"] != 2 or partial["cnthctl"] & 1:
                            raise RuntimeError("negative test did not withhold EL1PCTEN")
                        if b"K18 ARM clock continuation" in serial:
                            raise RuntimeError("trapped counter case reached clock continuation")
                        connection.close()
                        return {"case": case, "profile": profile,
                                "fault": record, "clock": partial,
                                "serial": harness.TERMINAL_ESCAPE.sub(b"", serial).decode(
                                    "utf-8", errors="replace")}
                elif case.startswith("bad-frequency"):
                    if fault_raw[:8] == struct.pack("<Q", mmu.FAULT_MAGIC):
                        trap_address = (kernel_base + symbols["k18_clock_failure_trap"]
                                        - layout.load_min_vaddr)
                        record = _validate_terminal_clock_fault(
                            fault_raw, expected_elr=trap_address)
                        expected_freq = {"bad-frequency-zero": 0,
                                         "bad-frequency-low": 999_999,
                                         "bad-frequency-high": 10_000_000_001}[case]
                        if partial["injected_frequency"] != expected_freq:
                            raise RuntimeError("test frequency injection differs from requested case")
                        if b"K18 ARM clock continuation" in serial:
                            raise RuntimeError("invalid-frequency case reached continuation")
                        connection.close()
                        return {"case": case, "profile": profile,
                                "fault": record, "clock": partial,
                                "serial": harness.TERMINAL_ESCAPE.sub(b"", serial).decode(
                                    "utf-8", errors="replace")}
                if partial["status"] != 1:
                    continue
                if case != "normal":
                    raise RuntimeError("negative clock case completed as a normal boot")
                if b"K18 ARM clock continuation" not in serial:
                    continue
                mmu_address = kernel_base + symbols["k18_mmu_test_result"] - layout.load_min_vaddr
                mmu_raw = qmp.read_physical(directory, mmu_address,
                                            mmu.TEST_RESULT_BYTES, "clock-mmu-result.bin")
                mmu_result = mmu.decode_test_result(mmu_raw)
                if mmu_result["status"] != 1:
                    raise RuntimeError("Task 6 MMU continuation did not publish success")
                if b"K18 ARM MMU continuation" not in serial:
                    continue
                clock = decode_clock_result(clock_raw)
                if clock["source_el"] != source_el:
                    raise RuntimeError(
                        f"profile {profile} reported source EL {clock['source_el']}")
                validate_clock_profile(clock, profile)
                boot_info = qmp.read_physical(directory, mmu_result["boot_info"],
                                              128, "clock-bootinfo.bin")
                actual_source, = struct.unpack_from("<I", boot_info, 116)
                if actual_source != source_el:
                    raise RuntimeError("clock result source EL differs from boot-info")
                required = 0x81005
                if mmu_result["sctlr"] & required != required:
                    raise RuntimeError("MMU/cache/WXN state is not active at clock continuation")
                if (mmu_result["current_el"] != 4
                        or mmu_result["daif"] & DAIF_MASK_BITS != DAIF_MASK_BITS):
                    raise RuntimeError("clock continuation is not masked at EL1h")
                if source_el == 2 and not (clock["cnthctl"] & 1):
                    raise RuntimeError("EL2 handoff did not allow EL1 physical counter reads")
                tables = mmu.audit_enabled_tables(qmp, directory, mmu_result, kernel)
                live_profile = mmu.validate_live_fdt_expectation(
                    mmu_result["live_status"], mmu_result["live_fdt_address"],
                    mmu_result["live_fdt_bytes"], expected_live_status)
                connection.close()
                return {"case": case, "profile": profile, "clock": clock,
                        "mmu": mmu_result, "tables": tables,
                        "live_profile": live_profile,
                        "serial": harness.TERMINAL_ESCAPE.sub(b"", serial).decode(
                            "utf-8", errors="replace")}
    tail = harness.TERMINAL_ESCAPE.sub(b"", serial)[-1000:].decode("utf-8", errors="replace")
    raise RuntimeError(f"QEMU timeout before clock evidence; clock={partial if kernel_base else None!r} "
                       f"kernel_base={kernel_base!r} serial_tail={tail!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--profile", choices=("el1", "el2", "vhe"), required=True)
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--expect-live-status", type=int, choices=(0, 3), default=3,
                        help="require validated DTB status 0 or strict FDT_MISSING status 3")
    parser.add_argument("--timeout", type=positive_seconds, default=24.0)
    parser.add_argument("--case", choices=("normal", "bad-frequency-zero",
                                            "bad-frequency-low", "bad-frequency-high",
                                            "trap-counter"), default="normal")
    args = parser.parse_args()
    try:
        efi, kernel = args.efi, args.kernel
        if args.case != "normal" or args.profile != "el1":
            efi, kernel = build_test_variant(args.case, args.profile,
                                             args.expect_live_status)
        evidence = run_qemu_case(
            efi, kernel, qemu=args.qemu, profile=args.profile,
            firmware_code=args.firmware_code, firmware_vars=args.firmware_vars,
            timeout=args.timeout, case=args.case,
            expected_live_status=args.expect_live_status)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"qemu_clock_smoke: {error}\n")
    if "fault" in evidence:
        record = evidence["fault"]
        print(f"QEMU/AAVMF clock case {evidence['case']}: PASS; profile={args.profile}; "
              f"vector={record['vector']} ESR=0x{record['esr']:016x} "
              f"ELR=0x{record['elr']:016x} FAR=0x{record['far']:016x} "
              f"SPSR=0x{record['spsr']:016x}")
    else:
        clock = evidence["clock"]
        tables = evidence["tables"]
        print(f"QEMU/AAVMF clock case normal: PASS; profile={args.profile}; "
              f"source_EL={clock['source_el']} target_EL={clock['target_el']}; "
              f"CNTFRQ={clock['frequency']} Hz; "
              f"CNTPCT before=0x{clock['sample_before']:016x} "
              f"after=0x{clock['sample_after']:016x} "
              f"elapsed={clock['elapsed_ticks']} ticks; "
              f"deadline={clock['deadline_delta']}/{clock['deadline_budget']} ticks; "
              f"CNTHCTL=0x{clock['cnthctl']:x}; HCR_EL2=0x{clock['hcr_el2']:016x}; "
              f"ID_AA64MMFR1_EL1=0x{clock['id_aa64mmfr1_el1']:016x} "
              f"VH={clock['vhe_supported']}; DAIF=0x{clock['daif']:x}")
        print(f"QMP MMU map: {tables['leaves']}/{tables['independent_leaves']} exact leaves; "
              f"tables={tables['table_pages']} aliases={tables['alias_leaves']} "
              f"guards={tables['guard_pages']}")
    live_profile = evidence.get("live_profile", "validated live DTB"
                                 if args.expect_live_status == 0 else "FDT_MISSING")
    print(f"live firmware profile: {live_profile}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
