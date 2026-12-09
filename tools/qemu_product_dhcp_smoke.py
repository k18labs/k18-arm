#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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
    from . import qemu_https_product_smoke as https
else:
    import qemu_asm_smoke as harness
    import qemu_dhcp_peer as wire
    import qemu_https_product_smoke as https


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


def _check_park(directory, kernel, scenario, lease_seconds):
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
        runtime_pa = image_delta + elf_symbol(kernel, "k18_net_runtime_state")
        runtime = qmp.read_physical(directory, runtime_pa, 928, "runtime.bin")
        # net_runtime_abi.inc: disabled/status, error, lease, and cutoff.
        status, reason = struct.unpack_from("<II", runtime, 12)
        if ((status, reason) != (2, 16 if scenario == "nak" else 15)
                or any(runtime[72:104]) or any(runtime[872:880])):
            raise RuntimeError(f"guest retained a lease or failed for the wrong reason ({status}, {reason})")
        state_pa = image_delta + elf_symbol(kernel, "k18_https_product_state")
        # Read exactly the mutable portion and the immutable HTTPS tick Hz.
        state = qmp.read_physical(directory, state_pa, 240008, "https-wipe.bin")
        if any(state[:240000]) or not any(state[240000:]):
            raise RuntimeError("guest retained mutable HTTPS data or lost the counter frequency")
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


def _exercise(process, peer, cafile, directory, kernel, startup_timeout):
    wait_for_https(process, startup_timeout)
    stage = ssl.create_default_context(cafile=str(cafile))
    stage.minimum_version = stage.maximum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((socket.inet_ntoa(wire.GUEST), 443), timeout=3) as raw:
        with stage.wrap_socket(raw, server_hostname="localhost") as client:
            request_page(client, head_only=False)
            lease, t1, t2 = peer.lease
            if peer.acquired_at is None or time.monotonic() >= peer.acquired_at + t1:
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
                    process, remaining, remaining, expected_markers=(https.HTTPS_FAILURE_MARKER,),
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
            probe_stale_connection(client, None if peer.cutoff_window is None else peer.cutoff_window[1])
            peer.events.check()
            if marker_error is not None:
                raise marker_error
            _check_park(directory, kernel, peer.scenario, lease)


@contextmanager
def private_wire_guest(efi, kernel, strict_qemu, firmware_code, firmware_vars,
                       make_peer, startup_timeout, cpu):
    # A short private path avoids Linux's length limit for Unix socket names.
    with tempfile.TemporaryDirectory(prefix="k18-lease-") as directory, wire.tap() as tap_fd:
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
                host_port=1, cpu=cpu,
            )
            command[command.index("-netdev") + 1] = netdev
            command[-1] += ",mac=" + wire.GUEST_MAC.hex(":")
            command += ["-qmp", "unix:qmp.sock,server=on,wait=off"]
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
              scenario, lease, startup_timeout, cpu):
    def make_peer(listener, tap_fd):
        return wire.WirePeer(listener, tap_fd, PeerEvents(), lease, scenario)

    with private_wire_guest(efi, kernel, strict_qemu, firmware_code, firmware_vars,
                            make_peer, startup_timeout, cpu) as (process, peer, directory):
        try:
            _exercise(process, peer, cafile, directory, kernel, startup_timeout)
        except (RuntimeError, OSError) as error:
            peer.events.check()
            raise RuntimeError(f"{scenario}: {error}") from error


def run_maintenance(strict_qemu, firmware_code, firmware_vars, *, openssl, cpu,
                    scenario, lease, startup_timeout):
    # Refuse to attach the fixture TAP to a nonempty network namespace.
    if set(name for _, name in socket.if_nameindex()) != {"lo"}:
        raise RuntimeError("DHCP acceptance requires a fresh private network namespace")
    with https.product_fixture(openssl) as (efi, kernel, cafile, _):
        for mode in SCENARIOS if scenario == "all" else (scenario,):
            _scenario(efi, kernel, cafile, strict_qemu, firmware_code, firmware_vars,
                      mode, lease, startup_timeout, cpu)
            print(f"strict QEMU DHCP/HTTPS {mode}: pass", flush=True)


def run(efi: Path, kernel: Path, strict_qemu: str, firmware_code: Path,
        firmware_vars: Path, startup_timeout: float = 30,
        output_timeout: float = 30) -> bytes:
    """Boot the product and return captured serial output after the lease marker."""
    return harness.boot(
        efi, kernel, strict_qemu, firmware_code, firmware_vars,
        startup_timeout, output_timeout,
        expected_markers=EXPECTED_MARKERS,
        forbidden_markers=FAILURE_MARKERS,
        extra_qemu_args=[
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
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    try:
        if args.maintenance:
            run_maintenance(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                            openssl=args.openssl, cpu=args.cpu, scenario=args.maintenance,
                            lease=args.lease, startup_timeout=args.startup_timeout)
            return
        if args.efi is None or args.kernel is None:
            parser.error("--efi and --kernel are required for DHCP acquisition")
        run(args.efi, args.kernel, args.strict_qemu, args.strict_firmware_code,
            args.firmware_vars, args.startup_timeout, args.output_timeout)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print("strict QEMU: product acquired a DHCP lease through virtio-net")


if __name__ == "__main__":
    main()
