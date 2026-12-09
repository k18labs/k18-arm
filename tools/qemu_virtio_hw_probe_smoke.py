#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify virtio-net descriptor reuse through DHCP lease binding on strict QEMU."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import struct
import sys
from threading import Event
import time

import qemu_asm_smoke as harness

TX_MARKER = b"K18 ARM virtio TX completion pass"
RX_MARKER = b"K18 ARM virtio RX completion pass"
OFFER_MARKER = b"K18 ARM virtio DHCP offer pass"
TX_REUSE_MARKER = b"K18 ARM virtio TX reuse completion pass"
RX_REUSE_MARKER = b"K18 ARM virtio RX reuse completion pass"
LEASE_MARKER = b"K18 ARM virtio DHCP lease pass"
PROBE_MARKER = b"K18 ARM virtio DRIVER_OK pass"
EXPECTED_MARKERS = harness.MARKERS[:3] + (
    harness.MARKERS[-1], TX_MARKER, RX_MARKER, OFFER_MARKER,
    TX_REUSE_MARKER, RX_REUSE_MARKER, LEASE_MARKER, PROBE_MARKER,
)
FAILURE_MARKERS = (
    b"K18 ARM virtio probe no matching coherent net candidate",
    b"K18 ARM virtio probe queue activation failed",
    b"K18 ARM virtio probe TX failed",
    b"K18 ARM virtio probe RX failed",
    b"K18 ARM virtio probe DHCP offer rejected",
    b"K18 ARM virtio probe DHCP lease rejected",
)
LOOPBACK = "127.0.0.1"
ETHERNET_MIN = 14
ETHERNET_MAX = 1514
CLIENT_MAC = bytes.fromhex("02 00 5e 00 53 01")
SERVER_MAC = bytes.fromhex("02 00 5e 00 53 02")
XID = 0x4B313801
BROADCAST_MAC = b"\xff" * 6
BROADCAST_IP = b"\xff" * 4
SERVER_IP = bytes((10, 0, 2, 2))
OFFER_IP = bytes((10, 0, 2, 15))
DISCOVER, OFFER, REQUEST, ACK = 1, 2, 3, 5


def checksum(data: bytes) -> int:
    padded = data + bytes(len(data) % 2)
    total = sum(word[0] for word in struct.iter_unpack("!H", padded))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def dhcp_frame(message: int) -> bytes:
    """Build the fixture with explicit Ethernet, IPv4, UDP and DHCP fields."""
    reply = message in (OFFER, ACK)
    dhcp = bytearray(240)
    struct.pack_into("!BBBBIHH", dhcp, 0, 2 if reply else 1, 1, 6, 0, XID, 0, 0x8000)
    dhcp[28:34] = CLIENT_MAC
    dhcp[236:240] = bytes.fromhex("63 82 53 63")
    dhcp.extend((53, 1, message))
    if reply:
        dhcp[16:20] = OFFER_IP
        dhcp.extend(b"\x36\x04" + SERVER_IP)
        dhcp.extend(b"\x01\x04\xff\xff\xff\x00\x03\x04" + SERVER_IP)
        dhcp.extend(b"\x33\x04" + struct.pack("!I", 3600))
        src_mac, src_ip, ports = SERVER_MAC, SERVER_IP, (67, 68)
    else:
        if message == REQUEST:
            dhcp.extend(b"\x32\x04" + OFFER_IP + b"\x36\x04" + SERVER_IP)
        dhcp.extend(b"\x3d\x07\x01" + CLIENT_MAC)
        dhcp.extend(b"\x37\x04\x01\x03\x06\x33")
        src_mac, src_ip, ports = CLIENT_MAC, bytes(4), (68, 67)
    dhcp.append(0xFF)
    udp_len = 8 + len(dhcp)
    udp = bytearray(struct.pack("!HHHH", *ports, udp_len, 0)) + dhcp
    pseudo = src_ip + BROADCAST_IP + struct.pack("!BBH", 0, 17, udp_len)
    struct.pack_into("!H", udp, 6, checksum(pseudo + udp) or 0xFFFF)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len,
                               0, 0, 64, 17, 0, src_ip, BROADCAST_IP))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return BROADCAST_MAC + src_mac + b"\x08\x00" + ip + udp


def remaining(deadline: float) -> float:
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise TimeoutError("DHCP socket deadline expired")
    return timeout


def read_exact(conn: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) != size:
        conn.settimeout(remaining(deadline))
        part = conn.recv(size - len(data))
        if not part:
            raise RuntimeError("truncated QEMU DHCP socket record")
        data.extend(part)
    return bytes(data)


def write_exact(conn: socket.socket, data: bytes, deadline: float) -> None:
    pending = memoryview(data)
    while pending:
        conn.settimeout(remaining(deadline))
        count = conn.send(pending)
        if not count:
            raise RuntimeError("QEMU DHCP socket closed before the reply was sent")
        pending = pending[count:]


def read_frame(conn: socket.socket, deadline: float) -> bytes:
    size, = struct.unpack("!I", read_exact(conn, 4, deadline))
    if not ETHERNET_MIN <= size <= ETHERNET_MAX:
        raise RuntimeError(f"invalid QEMU DHCP frame length: {size}")
    return read_exact(conn, size, deadline)


def exchange(conn: socket.socket, deadline: float) -> None:
    """Validate the Discover and Request, and send their corresponding replies."""
    try:
        for message, name, reply in ((DISCOVER, "Discover", OFFER), (REQUEST, "Request", ACK)):
            if read_frame(conn, deadline) != dhcp_frame(message):
                raise RuntimeError(f"QEMU DHCP {name} did not match the expected Ethernet frame")
            frame = dhcp_frame(reply)
            write_exact(conn, struct.pack("!I", len(frame)) + frame, deadline)
        # QEMU closes the connection after the serial harness verifies the
        # last marker and stops it. Any extra byte indicates excess traffic.
        conn.settimeout(remaining(deadline))
        if conn.recv(1):
            raise RuntimeError("extra bytes after the DHCP Request frame")
    except TimeoutError as error:
        raise RuntimeError("QEMU DHCP socket exchange timed out") from error


def serve(listener: socket.socket, deadline: float, stop: Event) -> None:
    while not stop.is_set():
        try:
            listener.settimeout(min(0.1, remaining(deadline)))
        except TimeoutError as error:
            raise RuntimeError("QEMU DHCP socket connection timed out") from error
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            continue
        with conn:
            exchange(conn, deadline)
        return
    raise RuntimeError("QEMU stopped before establishing its DHCP socket")


def run(efi: Path, kernel: Path, qemu: str, firmware_code: Path,
        firmware_vars: Path, startup_timeout: float, output_timeout: float) -> bytes:
    """Require one valid peer exchange and all ordered guest markers."""
    stop = Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Bind first and keep the selected port through QEMU's lifetime.
        # The kernel chooses the port atomically, avoiding a release/bind race.
        listener.bind((LOOPBACK, 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        deadline = time.monotonic() + startup_timeout + output_timeout + 2
        with ThreadPoolExecutor(max_workers=1) as workers:
            peer = workers.submit(serve, listener, deadline, stop)
            try:
                output = harness.boot(
                    efi, kernel, qemu, firmware_code, firmware_vars, startup_timeout, output_timeout,
                    expected_markers=EXPECTED_MARKERS, forbidden_markers=FAILURE_MARKERS,
                    extra_qemu_args=("-global", "virtio-mmio.force-legacy=off",
                                     "-netdev", f"socket,id=net0,connect={LOOPBACK}:{port}",
                                     "-device", "virtio-net-device,netdev=net0"),
                )
                peer.result()
            finally:
                stop.set()
    return output + b"K18 ARM DHCP peer verified Discover and Request, sent Offer and ACK\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=harness.positive_seconds, default=30)
    parser.add_argument("--output-timeout", type=harness.positive_seconds, default=30)
    args = parser.parse_args()
    try:
        output = run(args.efi, args.kernel, args.qemu, args.firmware_code,
                     args.firmware_vars, args.startup_timeout, args.output_timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
