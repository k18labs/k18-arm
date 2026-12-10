#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot isolated PSCI startup images under the strict FDT-only firmware profile."""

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

from qemu_asm_smoke import read_boot_output
from qemu_platform_smoke import QMP, _decode_fdt_nodes, elf_symbol, qemu_session


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tools/phase2-build/smp-start-test.json"
CASES = ("normal", "CPU_ON denied", "late physical arrival", "invalid slot",
         "stale generation", "no response", "unsupported PSCI version",
         "missing CPU_ON64 feature", "duplicate context", "late ready publication",
         "CPU_ON denied after worker entry", "secondary without RNDR",
         "boot CPU without RNDR")
AFFINITY_MASK = 0xFF00FFFFFF
PAGE_MASK = (1 << 48) - 4096
PREPARED, ONLINE, FAILED = 1, 3, 4


def live_registers(qmp, cpu):
    output = qmp.command("human-monitor-command", **{
        "command-line": "info registers", "cpu-index": cpu,
    })
    return {name: int(value, 16) for name, value in
            re.findall(r"\b(PC|SP|X29)=([A-Fa-f0-9]+)", output)}


def wait_park(qmp, cpu, address):
    deadline = time.monotonic() + 4
    live = {}
    while time.monotonic() < deadline:
        live = live_registers(qmp, cpu)
        if live["PC"] in (address, address + 4):
            return live
        time.sleep(0.01)
    raise RuntimeError(f"CPU {cpu} did not reach park at {address:#x}; registers {live}")


def require(check, detail):
    if not check:
        raise RuntimeError(detail)


def verify(qmp, directory, image, cpus, case):
    symbols = {name: elf_symbol(image, name) for name in (
        "k18_smp_test_park", "k18_smp_test_result", "k18_smp_test_calls",
        "k18_smp_state", "k18_smp_test_registers", "k18_smp_online_park",
        "k18_smp_reject_park", "k18_mmu_output", "k18_boot_info_ptr", "k18_vectors",
        "k18_rng_state", "k18_rng_seed")}
    delta = live_registers(qmp, 0)["X29"] - symbols["k18_smp_test_result"]
    require(delta % 4096 == 0, "misaligned image relocation")
    boot_live = wait_park(qmp, 0, delta + symbols["k18_smp_test_park"])

    def read_symbol(name, size):
        return qmp.read_physical(directory, delta + symbols[name], size, name + ".bin")

    boot_pa, = struct.unpack("<Q", read_symbol("k18_boot_info_ptr", 8))
    boot = qmp.read_physical(directory, boot_pa, 128, "boot.bin")
    fdt_pa, fdt_bytes = struct.unpack_from("<QQ", boot, 48)
    # The handoff can retain a larger backing buffer than the FDT totalsize.
    fdt_header = qmp.read_physical(directory, fdt_pa, 40, "fdt-header.bin")
    fdt_total, = struct.unpack_from(">I", fdt_header, 4)
    require(40 <= fdt_total <= fdt_bytes, "invalid live FDT length")
    nodes = _decode_fdt_nodes(qmp.read_physical(directory, fdt_pa, fdt_total, "fdt.bin"))
    cpus_node, = [i for i, n in enumerate(nodes) if n["parent"] == 0 and n["name"] == "cpus"]
    affinities = [int.from_bytes(n["props"]["reg"], "big") for n in nodes
                  if n["parent"] == cpus_node and n["props"].get("device_type") == b"cpu\0"
                  and n["props"].get("status", b"okay\0") in (b"okay\0", b"ok\0")]
    require(len(set(affinities)) == len(affinities) == cpus, f"unexpected FDT CPUs {affinities}")
    mmu = struct.unpack_from("<3Q", read_symbol("k18_mmu_output", 40), 16)
    state = read_symbol("k18_smp_state", 64 + 8 * 128)
    snapshots = read_symbol("k18_smp_test_registers", 8 * 128)
    rng_states = read_symbol("k18_rng_state", 8 * 64)
    rng_seeds = read_symbol("k18_rng_seed", 8 * 32)
    boot_aff = struct.unpack_from("<Q", snapshots)[0] & AFFINITY_MASK
    affinities.remove(boot_aff)
    affinities.insert(0, boot_aff)
    reported_cpus, boot_slot = struct.unpack_from("<II", state, 16)
    generation, version, failures, _reserved = struct.unpack_from("<QIIQ", state, 32)
    require((reported_cpus, boot_slot) == (cpus, 0) and generation and not generation & 255,
            "invalid startup header")
    attempts, = struct.unpack("<I", read_symbol("k18_smp_test_calls", 4))
    startup_result = struct.unpack("<2I", read_symbol("k18_smp_test_result", 8))
    if case == 12:
        require(startup_result == (2, 0), f"CPU0 RNDR failure was not fail-closed: {startup_result}")
        require(attempts == 0 and version == 0 and failures == 0,
                "CPU0 entropy failure reached PSCI worker startup")
        require(struct.unpack_from("<QI", state, 64) == (affinities[0], ONLINE)
                and struct.unpack_from("<QI", state, 64 + 128) == (affinities[1], PREPARED),
                "CPU0 entropy failure changed secondary startup state")
        require(struct.unpack_from("<I", state, 64 + 88)[0] == 0
                and not any(rng_states) and not any(rng_seeds),
                "CPU0 entropy failure retained capability, DRBG, or seed data")
        require(not any(snapshots), "CPU0 entropy failure ran the post-start network fixture")
        return
    require(startup_result == (int(case in (6, 7)), 1),
            f"wrong startup or repeat result: {startup_result}; boot caps="
            f"{struct.unpack_from('<I', state, 64 + 88)[0]:#x}; RNG init="
            f"{struct.unpack_from('<I', rng_states, 36)[0]}; health="
            f"{struct.unpack_from('<I', rng_states, 48)[0]}")
    require(attempts == (0 if case in (6, 7) else cpus - 1), "wrong CPU_ON count")
    if cpus == 1 or case == 6:
        require(version == (2 if case == 6 else 0), "wrong PSCI version record")
    else:
        require(version >> 16 == 1, f"unexpected PSCI version {version:#x}")
    expected = [ONLINE] + [ONLINE if case in (0, 11) else FAILED] * (cpus - 1)
    if case in (6, 7):
        expected[1:] = [PREPARED] * (cpus - 1)
    if case == 8:
        expected = [FAILED if aff == 2 else ONLINE for aff in affinities]
    require(failures == expected.count(FAILED), f"wrong failure count {failures}")
    for slot, (aff, status) in enumerate(zip(affinities, expected)):
        row = state[64 + 128 * slot:64 + 128 * (slot + 1)]
        require(struct.unpack_from("<QI", row) == (aff, status), f"slot {slot} state or affinity")
        capabilities, = struct.unpack_from("<I", row, 88)
        if slot and status == FAILED and case in (2, 9, 10):
            require(capabilities == 0 and not any(rng_states[slot * 64:slot * 64 + 64])
                    and not any(rng_seeds[slot * 32:slot * 32 + 32]),
                    f"failed slot {slot} retained RNG capability, DRBG, or seed")
        if status == ONLINE and case == 11 and aff == 2:
            require(capabilities == 0 and not any(rng_states[slot * 64:slot * 64 + 64]),
                    f"RNDR-ineligible slot {slot} retained DRBG state or TLS capability")
        elif status == ONLINE:
            require(capabilities & 7 == 7, f"slot {slot} published ONLINE before RNDR/DRBG readiness")
            drbg = rng_states[slot * 64:slot * 64 + 64]
            require(struct.unpack_from("<II", drbg, 32) == (1, 1),
                    f"slot {slot} lacks an initialized per-core DRBG")
            require(struct.unpack_from("<I", drbg, 48)[0] == 1,
                    f"slot {slot} did not pass the per-core RNDR health check")
            require(not any(rng_seeds[slot * 32:slot * 32 + 32]),
                    f"slot {slot} retained its initialization seed")
        context, tick, budget, result = struct.unpack_from("<QQQi", row, 96)
        if slot and status != PREPARED:
            require((context, result) == (generation | slot, -3 if case in (1, 10) else 0)
                    and tick and budget, f"slot {slot} PSCI result, context or deadline")
        else:
            require((context, tick, budget, result) == (0, 0, 0, 0), "unsolicited request")
        observed = snapshots[128 * slot:128 * (slot + 1)]
        if slot and status == FAILED and case not in (1, 5):
            wait_park(qmp, aff, delta + symbols["k18_smp_reject_park"] + 32)
        if status != ONLINE and case not in (9, 10):
            require(not any(observed), f"rejected slot {slot} used a guarded stack")
            continue
        (mpidr, binding, vbar, sp, ttbr, tcr, mair, local_sctlr, daif, el, kp, ep
         ) = struct.unpack_from("<12Q", observed)
        kpa, ksize, epa, _esize, _ka, ktop = struct.unpack_from("<6Q", row, 16)
        require(mpidr & AFFINITY_MASK == aff and binding == (0x4B18000000000000 | slot << 24 | aff),
                f"slot {slot} MPIDR or TPIDR mismatch")
        require(vbar == delta + symbols["k18_vectors"] and el == 4 and daif & 0x3C0 == 0x3C0,
                f"slot {slot} exception configuration mismatch")
        require((ttbr, tcr, mair) == mmu and local_sctlr & 0x81005 == 0x81005,
                f"slot {slot} MMU register mismatch")
        require(sp == ktop == 0x7FF0011000 + (slot << 21)
                and (kp | ep) & 1 == 0 and kp & PAGE_MASK == kpa + ksize - 4096
                and ep & PAGE_MASK == epa, f"slot {slot} stack translation mismatch")
        if status == ONLINE:
            live = (boot_live if not slot else
                    wait_park(qmp, aff, delta + symbols["k18_smp_online_park"]))
            require(live["SP"] == sp, f"slot {slot} live stack mismatch")
    require(not any(state[64 + 128 * cpus:]) and not any(snapshots[128 * cpus:]),
            "an absent CPU slot was modified")
    online_states = [rng_states[i * 64:(i + 1) * 64] for i, status in enumerate(expected)
                     if status == ONLINE and not (case == 11 and affinities[i] == 2)]
    require(len({item[:32] for item in online_states}) == len(online_states),
            "online CPUs share DRBG key/counter state")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", default="tools/qemu-profile/qemu-virt-no-acpi")
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--case", type=int, choices=range(len(CASES)))
    args = parser.parse_args()
    base = ROOT / "build/phase2"
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="smp-start-", dir=base) as temporary:
        for case in (range(len(CASES)) if args.case is None else [args.case]):
            manifest = json.loads(MANIFEST.read_text())
            manifest["defines"][-1] = f"K18_SMP_START_TEST={case}"
            path = Path(temporary) / "manifest.json"
            path.write_text(json.dumps(manifest))
            out = Path(temporary) / f"case-{case}"
            subprocess.run([sys.executable, "tools/build_phase2_variant.py", "--manifest", str(path),
                            "--out", str(out)], check=True, cwd=ROOT)
            args.efi, args.kernel = out / "BOOTAA64.EFI", out / "KERNEL.ELF"
            sizes = (1, 2, 4) if case == 0 else (4,) if case in (8, 11) else (2,)
            for cpus in sizes:
                with qemu_session(args, machine="virt-10.2,acpi=off", smp_cpus=cpus,
                                  cpu="neoverse-n2") as (proc, directory):
                    marker = (b"K18 SMP CPU0 RNG fail closed" if case == 12
                              else b"K18 SMP startup fixture done")
                    read_boot_output(proc, 20, 30, expected_markers=(marker,),
                                     forbidden_markers=(b"K18 ARM terminal fault",
                                                        b"K18 ARM diagnostic UART ready"))
                    with socket.socket(socket.AF_UNIX) as connection:
                        connection.connect(str(directory / "qmp.sock"))
                        verify(QMP(connection, time.monotonic() + 12), directory, args.kernel, cpus, case)
                print(f"PASS {CASES[case]} ({cpus} CPUs)", flush=True)


if __name__ == "__main__":
    main()
