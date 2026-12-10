#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Check DHCP acquisition or live DHCP lease maintenance in strict QEMU."""

import argparse
from contextlib import contextmanager
import math
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

if __package__:
    from . import qemu_asm_smoke as harness
    from . import qemu_dhcp_peer as wire
    from . import qemu_concurrent_https_clients as concurrent_clients
    from . import qemu_https_product_smoke as https
    from . import qemu_memory_smoke as memory
    from . import check_kernel_elf as elf
else:
    import qemu_asm_smoke as harness
    import qemu_dhcp_peer as wire
    import qemu_concurrent_https_clients as concurrent_clients
    import qemu_https_product_smoke as https
    import qemu_memory_smoke as memory
    import check_kernel_elf as elf


READY_MARKER = harness.MARKERS[-1]
LEASE_MARKER = b"K18 ARM product DHCP lease pass"
FAILURE_MARKERS = (
    b"K18 ARM kernel SHA-256 pin mismatch",
    b"K18 ARM product DHCP init failed",
    b"K18 ARM product DHCP runtime failed",
    b"K18 ARM terminal fault",
)
EXPECTED_MARKERS = harness.MARKERS[:3] + (READY_MARKER, LEASE_MARKER)
SCENARIOS = ("renew", "rebind", "nak", "expiry", "expiry-pending")
HTTPS_STREAM_OFFSET = 98368
TLS13_STREAM_MAGIC = 0x31525453  # STR1; the initialized empty-stream marker.
PAGE_BYTES = 4096
SMP_MAGIC = 0x0031504D5338314B
SMP_VERSION = 1
SMP_HEADER_BYTES = 64
SMP_CPU_BYTES = 128
SMP_MAX_CPUS = 8
SMP_CPU_PREPARED = 1
SMP_CPU_ONLINE = 3
SMP_CPU_FLAG_BOOT = 1
SMP_KERNEL_GUARD = 0x7FF0000000
SMP_EXCEPTION_GUARD = 0x7FF1000000
SMP_CPU_SLOT_BYTES = 2 * 1024 * 1024
SMP_KERNEL_STACK_BYTES = 64 * 1024
SMP_EXCEPTION_STACK_BYTES = PAGE_BYTES
MMU_MAGIC = 0x0031554D38314B
MMU_VERSION = 2
MMU_OUT_BYTES = 640
SMP_STATE_BYTES = SMP_HEADER_BYTES + SMP_MAX_CPUS * SMP_CPU_BYTES


def parse_lease(value: str) -> tuple[int, int, int]:
    try:
        lease, t1, t2 = map(int, value.split(","))
    except ValueError as error:
        raise ValueError("expected lease,T1,T2 as integer seconds") from error
    if not 0 < t1 < t2 < lease - 1 <= 59:
        raise ValueError("test lease requires 0 < T1 < T2 < lease minus one second and lease <= 60")
    return lease, t1, t2


def wait_for_https(process, timeout: float) -> bytes:
    return harness.read_boot_output(
        process, timeout, timeout,
        expected_markers=EXPECTED_MARKERS + (https.HTTPS_LISTENING_MARKER,),
        forbidden_markers=FAILURE_MARKERS + (https.HTTPS_FAILURE_MARKER,),
    )


def wait_for_cutoff(process, window):
    earliest, latest = window
    remaining = max(0, latest - time.monotonic())
    try:
        harness.read_boot_output(
            process, remaining, remaining, expected_markers=(https.HTTPS_FAILURE_MARKER,),
            forbidden_markers=(b"K18 ARM terminal fault",),
        )
    except RuntimeError as error:
        raise RuntimeError(f"HTTPS missed lease cutoff window: {error}") from error
    if not earliest <= time.monotonic() <= latest:
        raise RuntimeError("HTTPS missed lease cutoff window")


class PeerEvents:
    def __init__(self, label="controlled DHCP peer"):
        self._label = label
        self._seen = set()
        self._error = None
        self._changed = threading.Condition()

    def record(self, event):
        with self._changed:
            self._seen.add(event)
            self._changed.notify_all()

    def fail(self, error):
        with self._changed:
            self._error = error
            self._changed.notify_all()

    def wait(self, event, *, timeout):
        with self._changed:
            if not self._changed.wait_for(
                lambda: event in self._seen or self._error is not None, timeout
            ):
                raise RuntimeError(f"missing {event}; observed {sorted(self._seen)!r}")
            if self._error is not None:
                raise RuntimeError(f"{self._label} failed: {self._error}") from self._error

    def check(self):
        with self._changed:
            if self._error is not None:
                raise RuntimeError(f"{self._label} failed: {self._error}") from self._error


def request_page(client, *, head_only):
    client.sendall(https.HEAD_REQUEST if head_only else https.GET_REQUEST)
    chunks = bytearray()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        client.settimeout(max(0.01, deadline - time.monotonic()))
        chunk = client.recv(4096)
        if not chunk:
            break
        chunks.extend(chunk)
        _, separator, body = chunks.partition(b"\r\n\r\n")
        if len(chunks) > 4096:
            raise RuntimeError("unexpectedly large HTTPS fixture response")
        if separator and (head_only or len(body) >= len(https.SITE_BODY)):
            break
    https._verify_response(bytes(chunks), head_only=head_only)


def probe_stale_connection(client, latest_cutoff=None):
    # Continue for 250 ms beyond the expiry implied by the conservative
    # cutoff upper edge. NAK does not need to wait for the old lease's expiry.
    deadline = (time.monotonic() + 0.5 if latest_cutoff is None else latest_cutoff + 1.25)
    client.settimeout(max(0.01, deadline - time.monotonic()))
    client.sendall(https.HEAD_REQUEST)
    client.settimeout(max(0.01, deadline - time.monotonic()))
    try:
        data = client.recv(1)
    except TimeoutError:
        return
    raise RuntimeError(f"guest replied or closed TLS after losing its lease: {data!r}")


def check_guest_cutoff(runtime, terminal_tick, expected_lease):
    # Runtime clock frequency and embedded DHCP client deadline/lease start.
    frequency, = struct.unpack_from("<Q", runtime, 48)
    deadline, = struct.unpack_from("<Q", runtime, 400 + 72)
    start, = struct.unpack_from("<Q", runtime, 400 + 88)
    if not 0 < frequency <= 1_000_000_000 or deadline - start != expected_lease * frequency:
        raise RuntimeError("live guest DHCP timer state differs from the offered lease")
    offset = terminal_tick - (deadline - frequency)
    if abs(offset) > frequency // 20:
        raise RuntimeError(f"guest timer missed lease cutoff ({offset / frequency * 1000:.3f} ms)")
    return offset / frequency * 1000


def audit_smp_stack_mappings(smp_state: bytes, mmu_output: bytes,
                             mappings: list[dict], *, expected_cpu_count: int | None = None,
                             expected_cpu_state: int = SMP_CPU_PREPARED) -> dict:
    """Validate each prepared CPU's stack aliases and unmapped guard slots."""
    if len(smp_state) != SMP_STATE_BYTES:
        raise ValueError("SMP state record has the wrong length")
    if len(mmu_output) != MMU_OUT_BYTES:
        raise ValueError("MMU output record has the wrong length")
    magic, = struct.unpack_from("<Q", smp_state, 0)
    version, status, cpu_count, boot_slot = struct.unpack_from("<4I", smp_state, 8)
    if magic != SMP_MAGIC or version != SMP_VERSION or status != 0:
        raise ValueError("SMP state header is invalid")
    if not 1 <= cpu_count <= SMP_MAX_CPUS or boot_slot >= cpu_count:
        raise ValueError("SMP state CPU count or boot slot is invalid")
    if expected_cpu_count is not None and cpu_count != expected_cpu_count:
        raise ValueError("prepared CPU count differs from the requested QEMU topology")
    if boot_slot != 0:
        raise ValueError("boot CPU was not placed in state slot zero")

    mmu_magic, = struct.unpack_from("<Q", mmu_output, 0)
    mmu_version, mmu_status = struct.unpack_from("<II", mmu_output, 8)
    root_pa, = struct.unpack_from("<Q", mmu_output, 16)
    pa_bits, = struct.unpack_from("<I", mmu_output, 44)
    table_count, = struct.unpack_from("<I", mmu_output, 48)
    mapping_count, = struct.unpack_from("<I", mmu_output, 52)
    kernel_guard, exception_guard, kernel_guard_bytes, exception_guard_bytes = \
        struct.unpack_from("<4Q", mmu_output, 56)
    if (mmu_magic != MMU_MAGIC or mmu_version != MMU_VERSION or mmu_status != 0
            or root_pa % PAGE_BYTES or not 32 <= pa_bits <= 48
            or not 1 <= table_count <= 512):
        raise ValueError("MMU output header is invalid")
    if ((kernel_guard, exception_guard) !=
            (SMP_KERNEL_GUARD, SMP_EXCEPTION_GUARD)
            or kernel_guard_bytes != PAGE_BYTES or exception_guard_bytes != PAGE_BYTES):
        raise ValueError("MMU guard-window metadata differs from the SMP layout")

    by_va = {}
    for mapping in mappings:
        va = mapping.get("va")
        if not isinstance(va, int) or va in by_va:
            raise ValueError("translation map has an invalid or duplicate VA")
        by_va[va] = mapping

    used_mpidrs = set()
    used_physical_pages = set()
    expected_alias_pages = 0
    expected_alias_vas = set()
    for slot in range(cpu_count):
        row = SMP_HEADER_BYTES + slot * SMP_CPU_BYTES
        mpidr, state, kernel_pa, kernel_bytes, exception_pa, exception_bytes, \
            kernel_alias, kernel_top, exception_alias, exception_top = \
            struct.unpack_from("<10Q", smp_state, row)
        flags, = struct.unpack_from("<I", smp_state, row + 92)
        if mpidr in used_mpidrs:
            raise ValueError("SMP state contains duplicate MPIDR affinities")
        used_mpidrs.add(mpidr)
        if state != expected_cpu_state:
            raise ValueError(
                f"QEMU memory audit CPU slot {slot} expected state {expected_cpu_state}, got {state}"
            )
        if flags != (SMP_CPU_FLAG_BOOT if slot == boot_slot else 0):
            raise ValueError("boot CPU flag does not match the selected boot slot")
        if (kernel_bytes != SMP_KERNEL_STACK_BYTES
                or exception_bytes != SMP_EXCEPTION_STACK_BYTES):
            raise ValueError("per-core stack size differs from the fixed ABI")
        for base, size in ((kernel_pa, kernel_bytes), (exception_pa, exception_bytes)):
            if (not base or base % PAGE_BYTES or size % PAGE_BYTES
                    or base >= (1 << pa_bits) or base + size > (1 << pa_bits)):
                raise ValueError("per-core stack physical range is invalid")
            for physical_page in range(base, base + size, PAGE_BYTES):
                if physical_page in used_physical_pages:
                    raise ValueError("per-core stacks reuse a physical page")
                used_physical_pages.add(physical_page)

        kernel_expected = kernel_guard + PAGE_BYTES + slot * SMP_CPU_SLOT_BYTES
        exception_expected = exception_guard + PAGE_BYTES + slot * SMP_CPU_SLOT_BYTES
        if (kernel_alias, exception_alias) != (kernel_expected, exception_expected):
            raise ValueError("per-core alias base does not match its reserved VA slot")
        if (kernel_top != kernel_alias + kernel_bytes
                or exception_top != exception_alias + exception_bytes):
            raise ValueError("per-core alias top does not match stack size")

        for alias, physical, size in (
            (kernel_alias, kernel_pa, kernel_bytes),
            (exception_alias, exception_pa, exception_bytes),
        ):
            stack_pages = set(range(alias, alias + size, PAGE_BYTES))
            for page_va in stack_pages:
                mapping = by_va.get(page_va)
                expected_pa = physical + (page_va - alias)
                if (mapping is None or mapping.get("pa") != expected_pa
                        or mapping.get("memory_type") != "normal"
                        or mapping.get("permission") != "rw"
                        or mapping.get("executable") is not False):
                    raise ValueError("stack alias is missing its exact Normal RW/XN mapping")
            expected_alias_pages += size // PAGE_BYTES
            expected_alias_vas.update(stack_pages)
            for physical_page in range(physical, physical + size, PAGE_BYTES):
                identity = by_va.get(physical_page)
                if (identity is None or identity.get("pa") != physical_page
                        or identity.get("memory_type") != "normal"
                        or identity.get("permission") != "rw"
                        or identity.get("executable") is not False):
                    raise ValueError("stack physical page lacks its exact Normal RW/XN identity mapping")
    for mapping in mappings:
        va = mapping["va"]
        for guard_base in (kernel_guard, exception_guard):
            if guard_base <= va < guard_base + SMP_MAX_CPUS * SMP_CPU_SLOT_BYTES:
                if va not in expected_alias_vas:
                    raise ValueError("guard or unused per-core alias slot is mapped")
    if mapping_count != len(mappings):
        raise ValueError("complete MMU mapping count differs from the live table walk")
    return {"cpu_count": cpu_count, "table_count": table_count,
            "stack_alias_pages": expected_alias_pages, "mapping_count": mapping_count}


def executable_image_delta(kernel, layout, pc, code_page):
    """Locate the identity-mapped kernel by matching the sampled PC page to its ELF."""
    if len(code_page) != PAGE_BYTES or pc % 4:
        raise ValueError("invalid architectural PC or code page")
    image = kernel.read_bytes()
    matches = []
    for index in range(layout.phnum):
        position = layout.phoff + index * elf.PROGRAM_HEADER.size
        header = elf.PROGRAM_HEADER.unpack_from(image, position)
        kind, flags, offset, vaddr, _, file_size, _, _ = header
        if kind != elf.PT_LOAD or not flags & elf.PF_X:
            continue
        for page in range(0, file_size, PAGE_BYTES):
            length = min(PAGE_BYTES, file_size - page)
            if pc % PAGE_BYTES >= length:
                continue
            raw = image[offset + page:offset + page + length]
            if raw.ljust(PAGE_BYTES, b"\0") == code_page:
                matches.append((pc & -PAGE_BYTES) - (vaddr + page))
    if len(matches) != 1:
        raise ValueError("live PC page does not uniquely identify the kernel executable")
    return matches[0]


def audit_stack_ownership(smp_state, table_pages, boot_info, extents, pa_bits):
    """Replay the boot allocator's first stack allocations from the EFI handoff."""
    boot_kernel_pa, boot_kernel_size = struct.unpack_from("<QQ", boot_info, 88)
    boot_exception_pa, = struct.unpack_from("<Q", boot_info, 120)
    cpu_count, = struct.unpack_from("<I", smp_state, 16)
    if not 1 <= cpu_count <= SMP_MAX_CPUS:
        raise ValueError("invalid CPU count in stack ownership audit")
    for slot in range(cpu_count):
        row = SMP_HEADER_BYTES + slot * SMP_CPU_BYTES
        kernel_pa, kernel_size, exception_pa, exception_size = struct.unpack_from(
            "<4Q", smp_state, row + 16)
        if (kernel_size, exception_size) != (SMP_KERNEL_STACK_BYTES, SMP_EXCEPTION_STACK_BYTES):
            raise ValueError("stack ownership audit received invalid stack sizes")
        if slot == 0 and (kernel_pa, kernel_size, exception_pa) != (
                boot_kernel_pa, boot_kernel_size, boot_exception_pa):
            raise ValueError("boot CPU stack ranges differ from the EFI handoff")
        for base, size in ((kernel_pa, kernel_size), (exception_pa, exception_size)):
            if any(page in table_pages for page in range(base, base + size, PAGE_BYTES)):
                raise ValueError("stack physical page is also a translation table")
            if slot:
                expected, extents = memory.allocate(
                    extents, size // PAGE_BYTES, 1, 1 << min(39, pa_bits))
                if not expected or base != expected:
                    raise ValueError("secondary stack differs from the EFI-derived allocation")


def audit_smp_page_tables(qmp, directory: Path, kernel: Path, image_delta: int,
                          *, expected_cpu_count: int | None = None,
                          expected_cpu_state: int = SMP_CPU_PREPARED) -> dict:
    """Walk the live page tables and validate every per-core alias and identity stack map."""
    import qemu_mmu_table_audit as table_audit
    from qemu_platform_smoke import BOOT_INFO_MAGIC, BOOT_INFO_SIZE, PLATFORM_OUT_BYTES, elf_symbol

    smp_state_pa = image_delta + elf_symbol(kernel, "k18_smp_state")
    smp_state = qmp.read_physical(directory, smp_state_pa, SMP_STATE_BYTES,
                                  "smp-state-audit.bin")
    mmu_output_pa = image_delta + elf_symbol(kernel, "k18_mmu_output")
    mmu_output = qmp.read_physical(directory, mmu_output_pa, MMU_OUT_BYTES,
                                   "smp-mmu-output-audit.bin")
    root_pa, = struct.unpack_from("<Q", mmu_output, 16)
    pa_bits, = struct.unpack_from("<I", mmu_output, 44)
    reported_table_count, = struct.unpack_from("<I", mmu_output, 48)
    if not 32 <= pa_bits <= 48:
        raise ValueError("guest reported an unsupported PA width")
    if root_pa % PAGE_BYTES or root_pa >= 1 << pa_bits:
        raise ValueError("guest reported an invalid translation-table root")
    table_pages = table_audit.collect_table_pages(
        lambda address: qmp.read_physical(
            directory, address, PAGE_BYTES, f"smp-table-{address:x}.bin"),
        root_pa, pa_bits=pa_bits, max_pages=512,
    )
    if len(table_pages) != reported_table_count:
        raise ValueError("walked page-table count differs from the complete MMU output record")
    mappings = table_audit.decode_page_tables(table_pages, root_pa, pa_bits=pa_bits)
    audit = audit_smp_stack_mappings(
        smp_state, mmu_output, mappings, expected_cpu_count=expected_cpu_count,
        expected_cpu_state=expected_cpu_state,
    )
    boot_pointer = qmp.read_physical(directory, image_delta + elf_symbol(kernel, "k18_boot_info_ptr"),
                                     8, "smp-boot-pointer.bin")
    boot_pa, = struct.unpack("<Q", boot_pointer)
    boot_info = qmp.read_physical(directory, boot_pa, BOOT_INFO_SIZE, "smp-boot-info.bin")
    if struct.unpack_from("<QII", boot_info) != (BOOT_INFO_MAGIC, 1, BOOT_INFO_SIZE):
        raise ValueError("invalid retained boot-info header")
    kernel_base, kernel_size, entry, boot_stack, stack_size = struct.unpack_from("<5Q", boot_info, 64)
    layout = elf.check_kernel_elf(kernel)
    if (kernel_base, kernel_size, entry) != (image_delta + layout.load_min_vaddr,
                                             layout.load_span, kernel_base + layout.entry_offset):
        raise ValueError("EFI handoff kernel location differs from the audited ELF")
    map_pa, map_size, stride, version = struct.unpack_from("<3QI", boot_info, 16)
    map_blob = qmp.read_physical(directory, map_pa, map_size, "smp-efi-map.bin")
    fdt_pa, fdt_size = struct.unpack_from("<QQ", boot_info, 48)
    boot_exception, = struct.unpack_from("<Q", boot_info, 120)
    retained = [(boot_pa, BOOT_INFO_SIZE), (map_pa, map_size), (fdt_pa, fdt_size),
                (kernel_base, kernel_size), (boot_stack, stack_size), (boot_exception, PAGE_BYTES)]
    # Both the memory state and platform output are within the retained kernel image.
    platform_pa = image_delta + elf_symbol(kernel, "k18_platform_output")
    platform = qmp.read_physical(directory, platform_pa, PLATFORM_OUT_BYTES, "smp-platform.bin")
    if struct.unpack_from("<QII", platform) != (0x31504638314B, 4, 0):
        raise ValueError("invalid platform header for stack allocation audit")
    reservation_count, = struct.unpack_from("<I", platform, 52)
    if reservation_count > 64:
        raise ValueError("invalid platform reservation count")
    for index in range(reservation_count):
        retained.append(struct.unpack_from("<QQ", platform, 576 + index * 16))
    extents = memory.usable_extents(
        map_blob, stride, [(base, base + size) for base, size in retained], version)
    audit_stack_ownership(smp_state, table_pages, boot_info, extents, pa_bits)
    return audit


def audit_running_smp_guest(directory: Path, kernel: Path,
                            expected_cpu_count: int) -> dict:
    """Audit a still-running guest after a live lease-renewal request."""
    import qemu_mmu_smoke as mmu
    from qemu_platform_smoke import QMP
    from check_kernel_elf import check_kernel_elf

    deadline = time.monotonic() + 4
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(4)
        connection.connect(str(directory / "qmp.sock"))
        qmp = QMP(connection, deadline)
        registers, _ = mmu._registers(qmp)
        layout = check_kernel_elf(kernel)
        pc = registers.get("PC", 0)
        code_page = qmp.read_physical(directory, pc & -PAGE_BYTES, PAGE_BYTES, "smp-live-code.bin")
        image_delta = executable_image_delta(kernel, layout, pc, code_page)
        result = audit_smp_page_tables(qmp, directory, kernel, image_delta,
                                       expected_cpu_count=expected_cpu_count,
                                       expected_cpu_state=SMP_CPU_ONLINE)
    print(f"strict QEMU live SMP map audit: PASS; cpus={result['cpu_count']}; "
          f"tables={result['table_count']}; "
          f"stack_pages={result['stack_alias_pages']}", flush=True)
    return result


def _check_park(directory, kernel, scenario, lease_seconds, expected_cpu_count):
    # Import the existing QMP/ELF utilities from this CLI's tools directory.
    import qemu_mmu_smoke as mmu
    from qemu_platform_smoke import QMP, elf_symbol
    from check_kernel_elf import check_kernel_elf

    deadline = time.monotonic() + 3
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(3)
        connection.connect(str(directory / "qmp.sock"))
        qmp = QMP(connection, deadline)
        registers, _ = mmu._registers(qmp)
        load_address = mmu._guest_kernel_base(qmp, directory, registers)
        if load_address is None:
            raise RuntimeError("parked QEMU guest has no valid boot-info base")
        layout = check_kernel_elf(kernel)
        image_delta = load_address - layout.load_min_vaddr
        pc = registers.get("PC", 0)
        if not load_address <= pc < load_address + layout.load_span:
            raise RuntimeError(f"guest CPU did not park in the product kernel (PC={pc:#x})")
        # WFE and its back branch, preceded by DAIFSet #15, in kernel_entry.S.
        park = bytes.fromhex("df4f03d55f2003d5ffffff17")
        instructions = qmp.read_physical(directory, pc - 8, 20, "park.bin")
        if instructions.find(park) not in (0, 4):
            raise RuntimeError("guest CPU did not enter the masked kernel WFE loop")
        smp_audit = audit_smp_page_tables(
            qmp, directory, kernel, image_delta,
            expected_cpu_count=expected_cpu_count,
            expected_cpu_state=SMP_CPU_ONLINE,
        )
        print(f"strict QEMU SMP map audit: PASS; cpus={smp_audit['cpu_count']}; "
              f"tables={smp_audit['table_count']}; "
              f"stack_pages={smp_audit['stack_alias_pages']}", flush=True)
        runtime_pa = image_delta + elf_symbol(kernel, "k18_net_runtime_state")
        runtime = qmp.read_physical(directory, runtime_pa, 928, "runtime.bin")
        # net_runtime_abi.inc: disabled/status, error, lease, and cutoff.
        status, reason = struct.unpack_from("<II", runtime, 12)
        if ((status, reason) != (2, 16 if scenario == "nak" else 15)
                or any(runtime[72:104]) or any(runtime[872:880])):
            raise RuntimeError(f"guest retained a lease or failed for the wrong reason ({status}, {reason})")
        state_pa = image_delta + elf_symbol(kernel, "k18_net_client0_https_state")
        # Read exactly the mutable portion and the immutable HTTPS tick Hz.
        state = qmp.read_physical(directory, state_pa, 240008, "https-wipe.bin")
        mutable = bytearray(state[:240000])
        stream_magic, = struct.unpack_from("<I", mutable, HTTPS_STREAM_OFFSET)
        mutable[HTTPS_STREAM_OFFSET:HTTPS_STREAM_OFFSET + 8] = bytes(8)
        if any(mutable) or stream_magic != TLS13_STREAM_MAGIC or not any(state[240000:]):
            retained = [index for index, value in enumerate(mutable) if value][:16]
            tick_hz, = struct.unpack_from("<Q", state, 240000)
            raise RuntimeError(
                "guest retained mutable HTTPS data or lost the counter frequency "
                f"(first_nonzero_offsets={retained}, stream_magic={stream_magic:#x}, "
                f"tick_hz={tick_hz})"
            )
        if scenario.startswith("expiry"):
            service_pa = image_delta + elf_symbol(kernel, "k18_net_service_state")
            # K18_NET_SERVICE_ST_NOW is the final service turn's timer sample.
            now, = struct.unpack("<Q", qmp.read_physical(
                directory, service_pa + 5040, 8, "terminal-tick.bin",
            ))
            offset_ms = check_guest_cutoff(runtime, now, lease_seconds)
            print(f"strict QEMU {scenario}: last service turn {offset_ms:+.3f} ms from guest cutoff",
                  flush=True)
        if scenario == "expiry-pending":
            # K18_NET_SERVICE_ST_CONN + K18_TCP_CONN_ST_TX_LEN.
            pending = qmp.read_physical(directory, service_pa + 80 + 52, 4, "pending.bin")
            if not any(pending):
                raise RuntimeError("guest did not have unacknowledged TCP data at cutoff")


def _optional_elf_symbol(lookup, kernel, symbol):
    """Return None only when a diagnostic-only symbol is absent."""
    try:
        return lookup(kernel, symbol)
    except RuntimeError as error:
        if str(error) == f"expected one {symbol} symbol, found 0":
            return None
        raise


def _boot_diagnostics(directory, kernel):
    """Report bounded kernel stage/status fields when serial readiness times out."""
    import qemu_mmu_smoke as mmu
    from qemu_platform_smoke import QMP, elf_symbol
    from check_kernel_elf import check_kernel_elf

    deadline = time.monotonic() + 2
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(2)
        connection.connect(str(directory / "qmp.sock"))
        qmp = QMP(connection, deadline)
        registers, _ = mmu._registers(qmp)
        layout = check_kernel_elf(kernel)
        pc = registers.get("PC", 0)
        code_page = qmp.read_physical(directory, pc & -PAGE_BYTES, PAGE_BYTES,
                                      "boot-diagnostic-code.bin")
        image_delta = executable_image_delta(kernel, layout, pc, code_page)

        def read(symbol, size):
            address = image_delta + elf_symbol(kernel, symbol)
            try:
                return qmp.read_physical(directory, address, size,
                                         f"boot-diagnostic-{symbol}.bin")
            except Exception as error:
                raise RuntimeError(f"cannot read {symbol} at {address:#x}: {error}") from error

        def read_optional(symbol, size):
            offset = _optional_elf_symbol(elf_symbol, kernel, symbol)
            if offset is None:
                return None
            address = image_delta + offset
            try:
                return qmp.read_physical(
                    directory, address, size, f"boot-diagnostic-{symbol}.bin",
                )
            except Exception as error:
                raise RuntimeError(
                    f"cannot read {symbol} at {address:#x}: {error}"
                ) from error

        def read_at(symbol, offset, size):
            address = image_delta + elf_symbol(kernel, symbol) + offset
            try:
                return qmp.read_physical(
                    directory, address, size,
                    f"boot-diagnostic-{symbol}-{offset:x}.bin",
                )
            except Exception as error:
                raise RuntimeError(
                    f"cannot read {symbol}+{offset:#x} at {address:#x}: {error}"
                ) from error

        stage, = struct.unpack("<I", read("k18_phase2_stage", 4))
        smp = read("k18_smp_state", SMP_STATE_BYTES)
        magic, = struct.unpack_from("<Q", smp)
        version, status, cpu_count, boot_slot = struct.unpack_from("<4I", smp, 8)
        smp_rows = []
        for row in range(min(cpu_count, SMP_MAX_CPUS)):
            offset = SMP_HEADER_BYTES + row * SMP_CPU_BYTES
            mpidr, = struct.unpack_from("<Q", smp, offset)
            state, capabilities = struct.unpack_from("<II", smp, offset + 8)
            assignment, = struct.unpack_from("<I", smp, offset + 124)
            smp_rows.append((mpidr, state, capabilities, assignment))
        mmu_record = read("k18_mmu_output", MMU_OUT_BYTES)
        mmu_status, = struct.unpack_from("<I", mmu_record, 12)
        platform_record = read("k18_platform_output", 1824)
        platform_status, = struct.unpack_from("<I", platform_record, 12)
        smp_flags, psci_version, platform_cpu_count, platform_boot = struct.unpack_from(
            "<4I", platform_record, 1600,
        )
        platform_rows = [struct.unpack_from("<QI", platform_record, 1632 + row * 16)
                         for row in range(min(platform_cpu_count, SMP_MAX_CPUS))]
        product = read("k18_net_smp_product_state", 32)
        product_workers, = struct.unpack_from("<I", product, 12)
        product_gen, = struct.unpack_from("<Q", product, 16)
        slot0, slot1 = struct.unpack_from("<II", product, 24)
        dispatch = read("k18_smp_dispatch_state", 32)
        dispatch_version, dispatch_workers = struct.unpack_from("<II", dispatch, 8)
        dispatch_gen, = struct.unpack_from("<Q", dispatch, 16)
        dispatch_status, = struct.unpack_from("<I", dispatch, 24)
        scheduler = read("k18_smp_worker_sched_states", 64 + 1728 + 96)
        scheduler_gate, scheduler_last = struct.unpack_from("<II", scheduler, 1728)
        worker_runtime = scheduler[1728 + 64:1728 + 96]
        worker_magic, = struct.unpack_from("<Q", worker_runtime)
        worker_version, worker_phase, worker_id = struct.unpack_from("<III", worker_runtime, 8)
        worker_client, worker_rx_slot = struct.unpack_from("<II", worker_runtime, 20)
        worker_flags, = struct.unpack_from("<I", worker_runtime, 28)
        worker_diag_data = read_optional("k18_smp_worker_diag", 24)
        worker_diag = (struct.unpack("<6I", worker_diag_data)
                       if worker_diag_data is not None else None)
        lifecycle_fatal_data = read_optional("k18_smp_worker_lifecycle_fatal_code", 4)
        lifecycle_fatal = (struct.unpack("<I", lifecycle_fatal_data)[0]
                           if lifecycle_fatal_data is not None else None)
        lifecycle_https_data = read_optional("k18_smp_worker_lifecycle_https_status", 4)
        lifecycle_https_status = (struct.unpack("<I", lifecycle_https_data)[0]
                                  if lifecycle_https_data is not None else None)
        https_worker_diag_data = read_optional("k18_net_https_worker_diag", 16)
        https_worker_diag = (struct.unpack("<4I", https_worker_diag_data)
                             if https_worker_diag_data is not None else None)
        https_states = []
        tcp_states = []
        for label, https_symbol, service_symbol in (
            ("client0", "k18_net_client0_https_state", "k18_net_client0_service_state"),
            ("client1", "k18_net_client1_https_state", "k18_net_client1_service_state"),
        ):
            https_header = read_at(https_symbol, 0, 64)
            https_rx_len, https_rx_off, wire_len, wire_off = struct.unpack_from(
                "<4Q", https_header,
            )
            generation, tls_active, request_len = struct.unpack_from(
                "<QQQ", https_header, 40,
            )
            stream = read_at(https_symbol, 98368, 24)
            stream_magic, stream_used, stream_need = struct.unpack_from("<I4xQQ", stream)
            conn_state, = struct.unpack("<I", read_at(https_symbol, 115168, 4))
            response = struct.unpack(
                "<QQQ", read_at(https_symbol, 115136, 24),
            )  # response pointer, total length, offset
            http_out = struct.unpack(
                "<IIQIIII", read_at(https_symbol, 115096, 32),
            )  # selected response id, flags, pointer, total, head, send, body
            site = read_at(https_symbol, 240016, 40)
            site_base, site_length = struct.unpack_from("<QQ", site)
            response_preview = b""
            if response[0] and 0 < response[1] <= 65536:
                try:
                    response_preview = qmp.read_physical(
                        directory, response[0], min(response[1], 128),
                        f"boot-diagnostic-{https_symbol}-response.bin",
                    )
                except Exception as error:
                    response_preview = f"unreadable:{error}".encode()
            https_states.append((
                label, tls_active, generation, request_len, https_rx_len,
                https_rx_off, wire_len, wire_off, stream_magic, stream_used,
                stream_need, conn_state, response, http_out, site_base, site_length,
                response_preview,
            ))
            service = read_at(service_symbol, 80, 48)
            tcp_mode, = struct.unpack_from("<I", service, 8)
            snd_una, snd_nxt, rcv_nxt = struct.unpack_from("<III", service, 28)
            service_rx_len, = struct.unpack(
                "<Q", read_at(service_symbol, 2480, 8),
            )
            tcp_states.append((label, tcp_mode, snd_una, snd_nxt, rcv_nxt,
                               service_rx_len))
        ingress = read("k18_smp_dispatch_ingress_queues", 144)
        ingress_header = struct.unpack_from("<QIIQ", ingress)
        ingress_state = struct.unpack_from("<II", ingress, 64) + struct.unpack_from("<Q", ingress, 72)
        ingress_state += struct.unpack_from("<II", ingress, 128) + struct.unpack_from("<Q", ingress, 136)
        egress = read("k18_smp_dispatch_egress_queues", 144)
        egress_header = struct.unpack_from("<QIIQ", egress)
        egress_state = struct.unpack_from("<II", egress, 64) + struct.unpack_from("<Q", egress, 72)
        egress_state += struct.unpack_from("<II", egress, 128) + struct.unpack_from("<Q", egress, 136)
        clients = read("k18_net_client_table", 64 + 2 * 128)
        client_rows = [struct.unpack_from("<IIQQI", clients, 64 + row * 128)
                       for row in range(2)]
        runtime = read("k18_net_runtime_state", 928)
        rx_count, tx_count = struct.unpack_from("<II", runtime, 544)
        rx_queue = struct.unpack_from("<4H", runtime, 128)
        rx_dma_handle, = struct.unpack_from("<Q", runtime, 176 + 48)
        rx_dma_record = qmp.read_physical(directory, rx_dma_handle, 64,
                                          "boot-diagnostic-rx-dma-record.bin")
        rx_dma_base, = struct.unpack_from("<Q", rx_dma_record, 16)
        rx_dma_owner, = struct.unpack_from("<I", rx_dma_record, 40)
        rx_qcfg = struct.unpack_from("<3Q", runtime, 248)
        def dma_base(record_address, name):
            address = record_address
            try:
                record = qmp.read_physical(directory, address, 64, name)
            except Exception as error:
                raise RuntimeError(f"cannot read {name} at {address:#x}: {error}") from error
            return struct.unpack_from("<Q", record, 16)[0]
        rx_desc_pa = dma_base(rx_qcfg[0], "boot-diagnostic-rx-desc-record.bin")
        rx_avail_pa = dma_base(rx_qcfg[1], "boot-diagnostic-rx-avail-record.bin")
        rx_used_pa = dma_base(rx_qcfg[2], "boot-diagnostic-rx-used-record.bin")
        rx_desc = qmp.read_physical(directory, rx_desc_pa, 128,
                                    "boot-diagnostic-rx-desc.bin")
        rx_avail = qmp.read_physical(directory, rx_avail_pa, 32,
                                     "boot-diagnostic-rx-avail.bin")
        rx_used = qmp.read_physical(directory, rx_used_pa, 128,
                                    "boot-diagnostic-rx-used.bin")
        rx_avail_idx, = struct.unpack_from("<H", rx_avail, 2)
        rx_used_idx, = struct.unpack_from("<H", rx_used, 2)
        rx_used_entry = struct.unpack_from("<II", rx_used, 4 + (rx_queue[1] % rx_queue[0]) * 8)
        rx_dma_owner, rx_buffer = rx_dma_owner, rx_dma_base
        rx_desc0 = struct.unpack_from("<QII", rx_desc)
        tx_queue = struct.unpack_from("<4H", runtime, 152)
        tx_qcfg = struct.unpack_from("<3Q", runtime, 280)
        tx_used_pa = dma_base(tx_qcfg[2], "boot-diagnostic-tx-used-record.bin")
        tx_used = qmp.read_physical(directory, tx_used_pa, 128,
                                    "boot-diagnostic-tx-used.bin")
        tx_avail_pa = dma_base(tx_qcfg[1], "boot-diagnostic-tx-avail-record.bin")
        tx_avail = qmp.read_physical(directory, tx_avail_pa, 32,
                                     "boot-diagnostic-tx-avail.bin")
        tx_avail_idx, = struct.unpack_from("<H", tx_avail, 2)
        tx_used_idx, = struct.unpack_from("<H", tx_used, 2)
        pending_synack, = struct.unpack("<Q", read("k18_net_smp_product_pending_synack_len", 8))
        ipv6_tx_authority = read("k18_net_service_ipv6_state", 2)[1]
        route_calls = read_optional("k18_net_smp_product_diag_route_calls", 24)
        route_summary = ((struct.unpack_from("<Q", route_calls)[0],
                          struct.unpack_from("<I", route_calls, 8)[0],
                          struct.unpack_from("<Q", route_calls, 16)[0])
                         if route_calls is not None else None)
        route_result_data = read_optional("k18_net_smp_product_diag_route_result", 48)
        route_result = (struct.unpack("<6Q", route_result_data)
                        if route_result_data is not None else None)
        dispatch_result_data = read_optional(
            "k18_net_smp_product_diag_dispatch_result", 8,
        )
        dispatch_result = (struct.unpack("<Q", dispatch_result_data)[0]
                           if dispatch_result_data is not None else None)
        service_diag = read_optional("k18_net_smp_product_diag_service_stage", 8)
        if service_diag is None:
            service_stage = service_ethertype = None
        else:
            service_stage, = struct.unpack_from("<I", service_diag)
            service_ethertype, = struct.unpack_from("<H", service_diag, 4)
        service_status_data = read_optional(
            "k18_net_smp_product_diag_service_status", 4,
        )
        service_status = (struct.unpack("<I", service_status_data)[0]
                          if service_status_data is not None else None)
        tx_busy_data = read_optional("k18_net_runtime_diag_tx_busy", 20)
        tx_busy = struct.unpack("<5I", tx_busy_data) if tx_busy_data is not None else None
        return (f"QMP stage={stage} platform_status={platform_status} mmu_status={mmu_status} "
                f"smp_magic={magic:#x} smp_version={version} smp_status={status} "
                f"cpu_count={cpu_count} boot_slot={boot_slot} smp_rows={smp_rows} "
                f"product_workers={product_workers} product_gen={product_gen:#x} slots=({slot0},{slot1}) "
                f"dispatch=({dispatch_version},{dispatch_workers},{dispatch_gen:#x},{dispatch_status}) "
                f"scheduler=({scheduler_gate},{scheduler_last}) "
                f"queues_in=({ingress_header},{ingress_state}) "
                f"queues_out=({egress_header},{egress_state}) clients={client_rows} "
                f"runtime_rx_tx=({rx_count},{tx_count}) pending_synack={pending_synack} "
                f"ipv6_tx_authority={ipv6_tx_authority} "
                f"rx_ring={rx_queue} avail_idx={rx_avail_idx} used_idx={rx_used_idx} "
                f"rx_dma_owner={rx_dma_owner} rx_buffer={rx_buffer:#x} "
                f"rx_desc0={rx_desc0} rx_used_entry={rx_used_entry} "
                f"tx_ring={tx_queue} tx_avail_idx={tx_avail_idx} tx_used_idx={tx_used_idx} "
                f"tx_busy_diag={tx_busy} "
                f"route_calls={route_summary} "
                f"route_result={route_result} dispatch_result={dispatch_result} "
                f"service_stage={service_stage} ethertype={service_ethertype!r} "
                f"service_status={service_status} "
                f"worker=({worker_magic:#x},{worker_version},{worker_phase},{worker_id},"
                f"client={worker_client},rx_slot={worker_rx_slot},flags={worker_flags:#x},"
                f"diag={worker_diag},lifecycle_fatal={lifecycle_fatal},"
                f"https_status={lifecycle_https_status}) "
                f"https_worker_diag={https_worker_diag} "
                f"https_clients={https_states} tcp_clients={tcp_states} "
                f"platform_smp_flags={smp_flags:#x} "
                f"psci={psci_version} platform_cpus={platform_cpu_count} "
                f"platform_boot={platform_boot} rows={platform_rows} "
                f"pc={registers.get('PC', 0):#x} image_delta={image_delta:#x} "
                f"pc_elf={registers.get('PC', 0) - image_delta:#x}")


def _exercise(process, peer, cafile, directory, kernel, startup_timeout,
              expected_cpu_count, *, openssl="openssl", concurrent=False):
    wait_for_https(process, startup_timeout)
    lease, t1, t2 = peer.lease
    if peer.acquired_at is None:
        raise RuntimeError("HTTPS test started before DHCP lease acquisition")
    if concurrent:
        if peer.scenario not in ("renew", "rebind"):
            raise RuntimeError("concurrent HTTPS is supported only for renew/rebind scenarios")

        def before_second_client():
            renew_deadline = peer.acquired_at + t1 + 2
            peer.events.wait("renew request", timeout=max(0.1, renew_deadline - time.monotonic()))
            if peer.scenario == "rebind":
                peer.events.wait("rebind request", timeout=t2 - t1 + 2)

        # Begin with the two clients under test. An earlier single-client
        # probe would exercise only the product's serialized path and could
        # consume a singleton listener slot before the concurrency assertion.
        concurrent_clients.run_overlapping_pair(
            openssl, socket.inet_ntoa(wire.GUEST), 443, cafile, peer,
            before_second=before_second_client,
        )
        peer.events.wait("DHCP server ARP request", timeout=t1 + 2)
        peer.events.wait("renew request", timeout=2)
        if peer.scenario == "rebind":
            peer.events.wait("rebind request", timeout=t2 - t1 + 2)
        cutoff = peer.acquired_at + lease - 1
        time.sleep(max(0, cutoff + 0.25 - time.monotonic()))
        peer.events.check()
    else:
        stage = ssl.create_default_context(cafile=str(cafile))
        stage.minimum_version = stage.maximum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((socket.inet_ntoa(wire.GUEST), 443), timeout=3) as raw:
            with stage.wrap_socket(raw, server_hostname="localhost") as client:
                request_page(client, head_only=False)
                if time.monotonic() >= peer.acquired_at + t1:
                    raise RuntimeError("HTTPS did not complete a request before the initial T1")
                peer.events.wait("DHCP server ARP request", timeout=t1 + 2)
                peer.events.wait("renew request", timeout=2)
                if peer.scenario in ("rebind", "expiry", "expiry-pending"):
                    peer.events.wait("rebind request", timeout=t2 - t1 + 2)
                cutoff = peer.acquired_at + lease - 1
                if peer.scenario in ("renew", "rebind"):
                    time.sleep(max(0, cutoff + 0.25 - time.monotonic()))
                    request_page(client, head_only=True)
                    peer.events.check()
                    return
                if peer.scenario == "expiry-pending":
                    time.sleep(max(0, cutoff - 0.5 - time.monotonic()))
                    peer.drop_acks.set()
                    request_page(client, head_only=True)
                    peer.events.wait("TCP ACK withheld", timeout=1)
                marker_error = None
                if peer.scenario == "nak":
                    remaining = max(1, cutoff - time.monotonic() + 2)
                    harness.read_boot_output(
                        process, remaining, remaining,
                        expected_markers=(https.HTTPS_FAILURE_MARKER,),
                        forbidden_markers=(b"K18 ARM terminal fault",),
                    )
                    peer.terminal.set()
                else:
                    if peer.cutoff_window is None:
                        raise RuntimeError("missing calibrated DHCP cutoff window")
                    try:
                        wait_for_cutoff(process, peer.cutoff_window)
                        peer.terminal.set()
                    except RuntimeError as error:
                        marker_error = error
                    # Probe in the safety window even if the guest omitted the
                    # failure marker. The wire guard was armed before this probe.
                    time.sleep(max(0, peer.cutoff_window[1] - time.monotonic()))
                probe_stale_connection(
                    client, None if peer.cutoff_window is None else peer.cutoff_window[1]
                )
                peer.events.check()
                if marker_error is not None:
                    raise marker_error
                _check_park(directory, kernel, peer.scenario, lease, expected_cpu_count)


@contextmanager
def private_wire_guest(efi, kernel, strict_qemu, firmware_code, firmware_vars,
                       make_peer, startup_timeout, cpu, smp_cpus=1, *,
                       guest_addresses=(wire.GUEST,), extra_qemu_args=()):
    # A short private path avoids Linux's length limit for Unix socket names.
    with tempfile.TemporaryDirectory(prefix="k18-lease-") as directory, \
            wire.tap(guest_addresses=guest_addresses) as tap_fd:
        directory = Path(directory).resolve()
        disk = directory / "disk"
        boot = disk / "EFI" / "BOOT"
        boot.mkdir(parents=True)
        shutil.copyfile(efi, boot / "BOOTAA64.EFI")
        shutil.copyfile(kernel, disk / "KERNEL.ELF")
        writable_vars = directory / "vars.fd"
        shutil.copyfile(firmware_vars, writable_vars)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(directory / "wire.sock"))
            listener.listen(1)
            listener.settimeout(startup_timeout)
            netdev = "stream,id=net0,server=off,addr.type=unix,addr.path=wire.sock"
            executable = Path(shutil.which(strict_qemu) or strict_qemu).resolve()
            # Reuse the live HTTPS VM's strict boot arguments. Replace its user
            # network backend with the private wire before launching QEMU.
            command = https.tls_harness.qemu_argv(
                executable, firmware_code, writable_vars, disk,
                host_port=1, cpu=cpu, smp_cpus=smp_cpus,
            )
            command[command.index("-netdev") + 1] = netdev
            command[-1] += ",mac=" + wire.GUEST_MAC.hex(":")
            command += ["-qmp", "unix:qmp.sock,server=on,wait=off"]
            command.extend(extra_qemu_args)
            peer = make_peer(listener, tap_fd)
            with subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
                worker = threading.Thread(target=peer.bridge, daemon=True)
                worker.start()
                try:
                    yield process, peer, directory
                finally:
                    peer.stop.set()
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                    worker.join(timeout=2)


def _scenario(efi, kernel, cafile, strict_qemu, firmware_code, firmware_vars,
              scenario, lease, startup_timeout, cpu, smp_cpus, *,
              openssl="openssl", concurrent=False):
    def make_peer(listener, tap_fd):
        return wire.WirePeer(listener, tap_fd, PeerEvents(), lease, scenario)

    with private_wire_guest(efi, kernel, strict_qemu, firmware_code, firmware_vars,
                            make_peer, startup_timeout, cpu, smp_cpus) as (process, peer, directory):
        try:
            _exercise(process, peer, cafile, directory, kernel, startup_timeout,
                      smp_cpus, openssl=openssl, concurrent=concurrent)
            if scenario in ("renew", "rebind"):
                audit_running_smp_guest(directory, kernel, smp_cpus)
        except (RuntimeError, OSError) as error:
            peer.events.check()
            try:
                diagnostic = _boot_diagnostics(directory, kernel)
            except (OSError, RuntimeError, ValueError, struct.error) as diagnostic_error:
                diagnostic = f"QMP diagnostic unavailable: {diagnostic_error}"
            serial = https.tls_harness.read_available_serial(process.stdout)
            if serial:
                diagnostic += f"; serial_tail={serial[-4000:]!r}"
            trace = peer.tcp_trace.snapshot()[-32:]
            if trace:
                compact_trace = [(
                    item["direction"], socket.inet_ntop(
                        socket.AF_INET if item["family"] == 4 else socket.AF_INET6,
                        item["source"],
                    ), item["source_port"], item["destination_port"], item["flags"],
                    item["sequence"], item["acknowledgment"], item["payload_bytes"],
                    item["advertised_window"],
                ) for item in trace]
                diagnostic += f"; tcp_trace={compact_trace!r}"
            raise RuntimeError(f"{scenario}: {error}; {diagnostic}") from error


def run_maintenance(strict_qemu, firmware_code, firmware_vars, *, openssl, cpu,
                    scenario, lease, startup_timeout, smp_cpus=1,
                    concurrent=False):
    # Refuse to attach the fixture TAP to a nonempty network namespace.
    if set(name for _, name in socket.if_nameindex()) != {"lo"}:
        raise RuntimeError("DHCP acceptance requires a fresh private network namespace")
    with https.product_fixture(openssl) as (efi, kernel, cafile, _):
        for mode in SCENARIOS if scenario == "all" else (scenario,):
            _scenario(efi, kernel, cafile, strict_qemu, firmware_code, firmware_vars,
                      mode, lease, startup_timeout, cpu, smp_cpus,
                      openssl=openssl, concurrent=concurrent)
            print(f"strict QEMU DHCP/HTTPS {mode} ({smp_cpus} vCPUs): pass", flush=True)


def run(efi: Path, kernel: Path, strict_qemu: str, firmware_code: Path,
        firmware_vars: Path, startup_timeout: float = 30,
        output_timeout: float = 30, smp_cpus: int = 1) -> bytes:
    """Boot the product and return captured serial output after the lease marker."""
    return harness.boot(
        efi, kernel, strict_qemu, firmware_code, firmware_vars,
        startup_timeout, output_timeout,
        expected_markers=EXPECTED_MARKERS,
        forbidden_markers=FAILURE_MARKERS,
        extra_qemu_args=[
            "-smp", str(smp_cpus),
            "-global", "virtio-mmio.force-legacy=false",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0,bus=virtio-mmio-bus.0",
        ],
    )


def positive_seconds(value: str) -> float:
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive timeout")
    return seconds


def smp_cpu_count(value: str) -> int:
    try:
        count = int(value, 10)
    except ValueError as error:
        raise argparse.ArgumentTypeError("SMP CPU count must be an integer from 1 to 8") from error
    if not 1 <= count <= SMP_MAX_CPUS:
        raise argparse.ArgumentTypeError("SMP CPU count must be an integer from 1 to 8")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path)
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--strict-qemu", required=True)
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=positive_seconds, default=30)
    parser.add_argument("--output-timeout", type=positive_seconds, default=30)
    parser.add_argument("--maintenance", choices=("all", *SCENARIOS))
    parser.add_argument("--lease", type=parse_lease, default="12,4,8")
    parser.add_argument("--cpu", default="neoverse-n2")
    parser.add_argument("--smp-cpus", type=smp_cpu_count, default=1,
                        help="QEMU CPU count for memory audits; product secondary CPUs must be online")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument(
        "--concurrent-clients", action="store_true",
        help=("for renew/rebind maintenance, prove two OpenSSL TCP tuples overlap "
              "while client A holds a partial HTTP request; requires multi-client product support"),
    )
    args = parser.parse_args()
    try:
        if args.maintenance:
            run_maintenance(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                            openssl=args.openssl, cpu=args.cpu, scenario=args.maintenance,
                            lease=args.lease, startup_timeout=args.startup_timeout,
                            smp_cpus=args.smp_cpus, concurrent=args.concurrent_clients)
            return
        if args.efi is None or args.kernel is None:
            parser.error("--efi and --kernel are required for DHCP acquisition")
        run(args.efi, args.kernel, args.strict_qemu, args.strict_firmware_code,
            args.firmware_vars, args.startup_timeout, args.output_timeout, args.smp_cpus)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print("strict QEMU: product acquired a DHCP lease through virtio-net")


if __name__ == "__main__":
    main()
