#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise live network recovery in the isolated strict-QEMU HTTPS fixture."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import threading
import time

if __package__:
    from . import check_kernel_elf as elf
    from . import qemu_dhcp_peer as wire
    from . import qemu_https_client_lifecycle as lifecycle
    from . import qemu_https_product_smoke as https
    from . import qemu_mmu_smoke as mmu
    from . import qemu_product_dhcp_smoke as dhcp
else:
    import check_kernel_elf as elf
    import qemu_dhcp_peer as wire
    import qemu_https_client_lifecycle as lifecycle
    import qemu_https_product_smoke as https
    import qemu_mmu_smoke as mmu
    import qemu_product_dhcp_smoke as dhcp


ROOT = Path(__file__).resolve().parents[1]
REPLACEMENT_ADDRESS = socket.inet_aton("192.0.2.16")
DHCP_LEASE = (3600, 1800, 3150)
REQUEST_SYMBOL = "k18_net_recovery_test_request"
TRACE_FILE = "virtio-mmio.log"
QMP_TIMEOUT = 5.0
DMA_RECORD_BYTES = 64
DMA_RECORD_COUNT = 8
NETRT_RUNNING = 3
NETRT_LEASE_BOUND = 4


class RecoveryPeer(wire.WirePeer):
    """Serve the original lease, then gate the next ACK on the host's audit."""

    def __init__(self, listener, tap_fd):
        super().__init__(listener, tap_fd, dhcp.PeerEvents("controlled recovery peer"),
                         DHCP_LEASE, "renew")
        self.armed = threading.Event()
        self.initial_xid = None
        self.replacement_xid = None
        self.replacement_request = None

    def arm(self):
        if self.armed.is_set() or self.initial_xid is None:
            raise RuntimeError("peer must have served the original lease before arming recovery")
        self.armed.set()

    def guest_frame(self, frame):
        if not self.armed.is_set():
            response = super().guest_frame(frame)
            if self.acquired_at is not None:
                self.initial_xid = self.selected_xid
            return response

        parsed = wire.request(frame, guest_address=REPLACEMENT_ADDRESS)
        if parsed is None:
            self.tcp_trace.record(frame, "guest-to-tap")
            os.write(self.tap_fd, frame)
            return None
        event, packet = parsed
        xid = packet[4:8]
        if event == "discover":
            if xid in (bytes(4), self.initial_xid):
                raise RuntimeError("recovery did not choose a fresh nonzero DHCP transaction ID")
            if self.replacement_xid not in (None, xid):
                raise RuntimeError("recovery changed transaction ID after its initial DISCOVER")
            self.replacement_xid = xid
            self.events.record("replacement discover")
            return wire.reply(packet, 2, self.lease, broadcast=True,
                              guest_address=REPLACEMENT_ADDRESS)
        if event != "acquire request" or xid != self.replacement_xid:
            raise RuntimeError("recovery DHCP selection changed transaction ID or request type")
        self.replacement_request = packet
        self.events.record("replacement request")
        return None

    def send_stale_ack(self):
        packet = self.replacement_request
        if packet is None:
            raise RuntimeError("missing selecting REQUEST for the replacement lease")
        stale = packet[:4] + self.initial_xid + packet[8:]
        frame = wire.reply(stale, 5, self.lease, broadcast=True, guest_address=REPLACEMENT_ADDRESS)
        self.inject(frame)
        return frame

    def send_matching_ack(self):
        if self.replacement_request is None:
            raise RuntimeError("missing selecting REQUEST for the replacement lease")
        return self.inject(wire.reply(self.replacement_request, 5, self.lease, broadcast=True,
                                      guest_address=REPLACEMENT_ADDRESS))


def verify_reset_trace(trace):
    """Require a real MMIO STATUS reset, poll, and subsequent DRIVER_OK write."""
    status_writes = list(re.finditer(
        rb"virtio_mmio_write_offset virtio_mmio_write offset 0x70 value 0x([0-9a-f]+)\b", trace,
    ))
    resets = [entry for entry in status_writes if int(entry[1], 16) == 0]
    ready = [entry for entry in status_writes if int(entry[1], 16) == 0x0f]
    if (len(resets) != 1 or len(ready) != 1 or status_writes[0] != resets[0]
            or ready[0] != status_writes[-1]
            or b"virtio_mmio_read virtio_mmio_read offset 0x70\n"
            not in trace[resets[0].end():status_writes[1].start()]):
        raise RuntimeError("virtio-mmio trace lacks a single STATUS reset and poll before DRIVER_OK")


def _gdb_command(connection, replies, command):
    """Exchange a fixed ASCII command with the private QEMU GDB stub."""
    connection.sendall(b"$" + command + b"#%02x" % (sum(command) & 0xff))
    if replies.read(2) != b"+$":
        raise RuntimeError(f"QEMU GDB did not acknowledge {command!r}")
    payload = bytearray()
    for _ in range(64):
        byte = replies.read(1)
        if byte == b"#":
            break
        if not byte:
            raise RuntimeError("QEMU GDB closed mid-packet")
        payload.extend(byte)
    else:
        raise RuntimeError("QEMU GDB response exceeds its acceptance bound")
    if replies.read(2) != b"%02x" % (sum(payload) & 0xff):
        raise RuntimeError("QEMU GDB response checksum mismatch")
    connection.sendall(b"+")
    if payload != b"OK":
        raise RuntimeError(f"QEMU GDB command {command!r} failed: {bytes(payload)!r}")


def write_request(qmp, directory, address):
    """Write the request word in stopped guest RAM, then let CPU0 consume it."""
    qmp.deadline = time.monotonic() + QMP_TIMEOUT
    qmp.command("stop")
    try:
        if address % 4 or qmp.read_physical(directory, address, 4, "recovery-request.bin") != bytes(4):
            raise RuntimeError("live recovery test request word is unaligned or already pending")
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(QMP_TIMEOUT)
            connection.connect(str(directory / "gdb.sock"))
            with connection.makefile("rb") as replies:
                _gdb_command(connection, replies, b"Qqemu.PhyMemMode:1")
                _gdb_command(connection, replies, b"M%x,4:01000000" % address)
                _gdb_command(connection, replies, b"D")
    finally:
        qmp.deadline = time.monotonic() + QMP_TIMEOUT
        if not qmp.command("query-status")["running"]:
            qmp.command("cont")


@dataclass(frozen=True)
class GuestNetwork:
    status: int
    address: bytes
    device: int
    rx_next: int
    generation: int
    admission_closed: bool
    dispatch_generation: int
    dispatch_closed: bool
    workers: tuple[tuple[int, int, int], ...]
    dma_handles: tuple[int, ...]
    dma_banks: tuple[tuple[int, ...], ...]


def read_network(qmp, directory, symbols):
    qmp.deadline = time.monotonic() + QMP_TIMEOUT
    # net_runtime_abi.inc and net_smp_product_abi.inc.
    runtime = qmp.read_physical(directory, symbols["k18_net_runtime_state"], 1056,
                                "recovery-runtime.bin")
    product = qmp.read_physical(directory, symbols["k18_net_smp_product_state"], 36,
                                "recovery-product.bin")
    dispatch = qmp.read_physical(directory, symbols["k18_smp_dispatch_state"], 32,
                                 "recovery-dispatch.bin")
    workers, generation, slot0, slot1, closed = struct.unpack_from("<IQIII", product, 12)
    if workers != 2 or slot0 == slot1 or max(slot0, slot1) >= 3:
        raise RuntimeError("live recovery fixture is not using two distinct worker CPU slots")
    scheduler = symbols["k18_smp_worker_sched_states"]
    worker_states = []
    for slot in (slot0, slot1):
        # smp_worker_sched_abi.inc and smp_worker_abi.inc. Each scheduler
        # record has a request, ACK, and the embedded worker queue generation.
        snapshot = qmp.read_physical(directory, scheduler + 1728 * slot, 112,
                                     "recovery-worker.bin")
        worker_states.append(struct.unpack_from("<QQ72xQ", snapshot, 16))
    dma_epoch, = struct.unpack_from("<I", runtime, 920)
    if dma_epoch not in (1, 2):
        raise RuntimeError(f"invalid live DMA epoch {dma_epoch}")
    return GuestNetwork(
        status=struct.unpack_from("<I", runtime, 12)[0],
        address=runtime[76:80],
        device=struct.unpack_from("<Q", runtime, 56)[0],
        rx_next=struct.unpack_from("<H", runtime, 134)[0],
        generation=generation,
        admission_closed=bool(closed),
        dispatch_generation=struct.unpack_from("<Q", dispatch, 16)[0],
        dispatch_closed=bool(struct.unpack_from("<I", dispatch, 28)[0]),
        workers=tuple(worker_states),
        dma_handles=struct.unpack_from("<8Q", runtime, 176),
        dma_banks=tuple(struct.unpack_from("<8Q", runtime, 928 + 64 * epoch)
                        for epoch in range(dma_epoch)),
    )


def read_dma(qmp, directory, handles):
    qmp.deadline = time.monotonic() + QMP_TIMEOUT
    if len(set(handles)) != DMA_RECORD_COUNT or any(handle % DMA_RECORD_BYTES for handle in handles):
        raise RuntimeError("runtime DMA handles are not eight distinct aligned records")
    records = tuple(qmp.read_physical(directory, handle, DMA_RECORD_BYTES, "recovery-dma.bin")
                    for handle in handles)
    # K18_DMA_REC_STATUS and K18_DMA_REC_FLAGS are separate fields.
    for record in records:
        magic, version, status, page, size, pages = struct.unpack_from("<QIIQQI", record)
        flags, = struct.unpack_from("<I", record, 48)
        if ((magic, version, status, size, pages, flags) != (0x31414d4438314b, 1, 0, 4096, 1, 1)
                or page % 4096 or not 0x40000000 <= page <= 0x50000000 - size):
            raise RuntimeError("runtime DMA record is not an active single-page guest allocation")
    return records


def verify_dma_replacement(original, original_records, replacement, replacement_records):
    old_pages = {struct.unpack_from("<Q", record, 16)[0] for record in original_records}
    new_pages = {struct.unpack_from("<Q", record, 16)[0] for record in replacement_records}
    if (len(old_pages) != DMA_RECORD_COUNT or len(new_pages) != DMA_RECORD_COUNT
            or old_pages & new_pages or set(original.dma_handles) & set(replacement.dma_handles)):
        raise RuntimeError("recovery reused an old DMA page or record")


def _wait_for_network(qmp, directory, symbols, peer, check, timeout):
    deadline = time.monotonic() + timeout
    while True:
        peer.events.check()
        state = read_network(qmp, directory, symbols)
        if check(state):
            return state
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"guest did not reach the expected recovery state: {state!r}")
        time.sleep(min(remaining, 0.02))


def _exercise(qmp, directory, kernel, elf_symbol, peer, ca_file, client_timeout, recovery_timeout):
    registers, _ = mmu._registers(qmp)
    pc = registers.get("PC", 0)
    code_page = qmp.read_physical(directory, pc & -dhcp.PAGE_BYTES, dhcp.PAGE_BYTES,
                                  "recovery-live-code.bin")
    delta = dhcp.executable_image_delta(kernel, elf.check_kernel_elf(kernel), pc, code_page)
    symbols = {name: delta + elf_symbol(kernel, name) for name in (
        REQUEST_SYMBOL, "k18_net_runtime_state", "k18_net_smp_product_state",
        "k18_smp_worker_sched_states", "k18_smp_dispatch_state",
    )}
    initial = read_network(qmp, directory, symbols)
    if (initial.status != NETRT_LEASE_BOUND or initial.address != wire.GUEST
            or not initial.generation or initial.admission_closed or initial.dispatch_closed
            or initial.dispatch_generation != initial.generation
            or initial.workers != ((0, 0, initial.generation),) * 2
            or initial.dma_banks != (initial.dma_handles,)):
        raise RuntimeError(f"original network is not serving with two workers: {initial!r}")
    initial_records = read_dma(qmp, directory, initial.dma_handles)
    trace_path = directory / TRACE_FILE
    trace_start = trace_path.stat().st_size

    peer.arm()
    request = symbols[REQUEST_SYMBOL]
    write_request(qmp, directory, request)
    peer.events.wait("replacement request", timeout=recovery_timeout)
    waiting = read_network(qmp, directory, symbols)
    if (waiting.status != NETRT_RUNNING or any(waiting.address) or not waiting.admission_closed
            or not waiting.dispatch_closed or waiting.dispatch_generation != waiting.generation
            or waiting.generation != initial.generation + 1 or waiting.device != initial.device
            or waiting.workers != ((initial.generation,) * 3,) * 2
            or waiting.dma_banks != (initial.dma_handles, waiting.dma_handles)):
        raise RuntimeError(f"guest reached DHCP selection without a new closed epoch: {waiting!r}")
    if qmp.read_physical(directory, request, 4, "recovery-consumed.bin") != bytes(4):
        raise RuntimeError("CPU0 did not consume the live recovery test request")
    old_records = read_dma(qmp, directory, initial.dma_handles)
    for initial_record, retained in zip(initial_records, old_records):
        # A packet could complete before the CPU0 pause. Compare the immutable
        # identity fields across that transition, and all fields after reset.
        if initial_record[:40] + initial_record[44:] != retained[:40] + retained[44:]:
            raise RuntimeError("recovery changed an original DMA record identity")
    replacement_records = read_dma(qmp, directory, waiting.dma_handles)
    verify_dma_replacement(initial, old_records, waiting, replacement_records)
    with trace_path.open("rb") as trace:
        trace.seek(trace_start)
        verify_reset_trace(trace.read(1024 * 1024))

    stale_ack = peer.send_stale_ack()
    # The last two handles are the RX and TX packet pages. QEMU prepends
    # a 12-byte virtio-net header in the RX page used for this reply.
    rx_page, = struct.unpack_from("<Q", replacement_records[6], 16)

    def passed_stale(state):
        if (state.status != NETRT_RUNNING or any(state.address)
                or not state.admission_closed or not state.dispatch_closed):
            raise RuntimeError(f"guest accepted a stale-XID ACK or reopened early: {state!r}")
        return state.rx_next > waiting.rx_next and qmp.read_physical(
            directory, rx_page + 12, len(stale_ack), "recovery-stale-ack.bin",
        ) == stale_ack

    _wait_for_network(qmp, directory, symbols, peer, passed_stale, recovery_timeout)
    peer.send_matching_ack()
    rebound = _wait_for_network(
        qmp, directory, symbols, peer,
        lambda state: state.status == NETRT_LEASE_BOUND and state.address == REPLACEMENT_ADDRESS
        and not state.admission_closed and not state.dispatch_closed
        and state.dispatch_generation == state.generation
        and state.workers == ((0, 0, state.generation),) * 2,
        recovery_timeout,
    )
    if (rebound.generation != waiting.generation or rebound.dma_banks != waiting.dma_banks
            or rebound.dma_handles != waiting.dma_handles):
        raise RuntimeError("matching DHCP ACK changed the DMA or worker epoch")
    lifecycle._verified_get(socket.inet_ntoa(REPLACEMENT_ADDRESS), ca_file, timeout=client_timeout)
    peer.events.check()
    if read_dma(qmp, directory, initial.dma_handles) != old_records:
        raise RuntimeError("recovered HTTPS traffic changed an original DMA record")


def run(strict_qemu, firmware_code, firmware_vars, *, openssl="openssl",
        cpu="neoverse-n2", startup_timeout=60.0, client_timeout=20.0,
        recovery_timeout=10.0, ipv4_only=False):
    from qemu_platform_smoke import QMP, elf_symbol

    if set(name for _, name in socket.if_nameindex()) != {"lo"}:
        raise RuntimeError("network recovery acceptance requires a fresh private network namespace")
    with https.product_fixture(openssl, ipv4_only=ipv4_only, recovery_test=True) as fixture:
        efi, kernel, ca_file, _ = fixture
        if dhcp._optional_elf_symbol(elf_symbol, kernel, REQUEST_SYMBOL) is None:
            raise RuntimeError(f"recovery fixture lacks the CPU0 trigger {REQUEST_SYMBOL}")
        with dhcp.private_wire_guest(
            efi, kernel, strict_qemu, firmware_code, firmware_vars, RecoveryPeer,
            startup_timeout, cpu, smp_cpus=3, guest_addresses=(wire.GUEST, REPLACEMENT_ADDRESS),
            extra_qemu_args=("-gdb", "unix:gdb.sock,server=on,wait=off",
                             "-trace", f"enable=virtio_mmio_*,file={TRACE_FILE}"),
        ) as (process, peer, directory):
            try:
                dhcp.wait_for_https(process, startup_timeout)
                peer.events.wait("acquire request", timeout=startup_timeout)
                port, _, started = lifecycle._verified_get(socket.inet_ntoa(wire.GUEST), ca_file,
                                                           timeout=client_timeout)
                lifecycle.assert_clean_tcp_close(peer.tcp_trace, port, since=started)
                with socket.socket(socket.AF_UNIX) as connection:
                    connection.settimeout(QMP_TIMEOUT)
                    connection.connect(str(directory / "qmp.sock"))
                    qmp = QMP(connection, time.monotonic() + QMP_TIMEOUT)
                    _exercise(qmp, directory, kernel, elf_symbol, peer, ca_file,
                              client_timeout, recovery_timeout)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                raise RuntimeError(f"network recovery acceptance failed: {error}; "
                                   f"{lifecycle._diagnostic(peer, process)}") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-qemu", default=str(ROOT / "tools/qemu-profile/qemu-virt-no-acpi"))
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cpu", default="neoverse-n2")
    parser.add_argument("--startup-timeout", type=https.tls_harness.positive_timeout, default=60)
    parser.add_argument("--client-timeout", type=https.tls_harness.positive_timeout, default=20)
    parser.add_argument("--recovery-timeout", type=https.tls_harness.positive_timeout, default=10)
    parser.add_argument("--ipv4-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        run(args.strict_qemu, args.strict_firmware_code, args.firmware_vars, openssl=args.openssl,
            cpu=args.cpu, startup_timeout=args.startup_timeout, client_timeout=args.client_timeout,
            recovery_timeout=args.recovery_timeout, ipv4_only=args.ipv4_only)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print("strict QEMU live recovery passed with two workers and a verified HTTPS request")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
