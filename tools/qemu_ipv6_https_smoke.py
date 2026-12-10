#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise dual-stack HTTPS on a controlled private strict-QEMU link."""

import argparse
from contextlib import contextmanager
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
import os
import socket
import ssl
import struct
import subprocess
import threading
import time

if __package__:
    from . import qemu_dhcp_peer as wire
    from . import qemu_https_product_smoke as https
    from . import qemu_product_dhcp_smoke as dhcp
else:
    import qemu_dhcp_peer as wire
    import qemu_https_product_smoke as https
    import qemu_product_dhcp_smoke as dhcp


PREFIX = IPv6Network("2001:db8:1:2::/64")
HOST = IPv6Address("2001:db8:1:2::2")
OFF_LINK_HOST = IPv6Address("2001:db8:10::2")
ROUTER = IPv6Address("fe80::2")
INVALID_ROUTER = IPv6Address("fe80::3")
INVALID_PREFIX = IPv6Network("2001:db8:1:3::/64")
ALL_NODES = IPv6Address("ff02::1").packed
ZERO = bytes(16)
ETH_IPV6 = b"\x86\xdd"
ICMP6 = 58
TCP = 6
NS = 135
NA = 136
DHCP_LEASE = (120, 60, 100)
wait_for_https = dhcp.wait_for_https
request_page = dhcp.request_page


def require_slaac(value):
    """Check that the peer observed a usable local IID under the test prefix."""
    try:
        address = IPv6Address(value)
    except (TypeError, ValueError) as error:
        raise RuntimeError("malformed SLAAC address") from error
    iid = address.packed[8:]
    if (address not in PREFIX or address == HOST or not any(iid) or iid[0] & 3):
        raise RuntimeError(f"invalid SLAAC address {address}")
    return address


def wait_address(peer, timeout):
    peer.events.wait("DAD", timeout=timeout)
    return require_slaac(peer.dad_address)


def solicited_node(target):
    return bytes.fromhex("ff0200000000000000000001ff") + target[-3:]


def multicast_mac(address):
    return b"\x33\x33" + address[-4:]


def upper_checksum(source, destination, protocol, payload):
    pseudo = source + destination + struct.pack("!I3xB", len(payload), protocol)
    return wire.checksum(pseudo + payload)


def nd_frame(source, destination, sender, target_mac, payload, *, hop_limit=255):
    checksum = upper_checksum(source, destination, ICMP6, payload)
    payload = payload[:2] + struct.pack("!H", checksum) + payload[4:]
    header = struct.pack("!IHBB", 6 << 28, len(payload), ICMP6, hop_limit)
    return target_mac + sender + ETH_IPV6 + header + source + destination + payload


def solicitation(source, target, sender):
    destination = solicited_node(target)
    packet = struct.pack("!BBHI", NS, 0, 0, 0) + target
    if source != ZERO:
        packet += b"\x01\x01" + sender
    return nd_frame(source, destination, sender, multicast_mac(destination), packet)


def advertisement(target, destination, *, valid):
    body = struct.pack("!BBHI", NA, 0, 0, 0x60000000) + target + b"\x02\x01" + wire.TAP_MAC
    return nd_frame(target, destination, wire.TAP_MAC, wire.GUEST_MAC, body,
                    hop_limit=255 if valid else 64)


def router_advertisement(router_lifetime, prefix_lifetime, *, valid=True):
    router, sender, prefix, hop_limit = (
        (ROUTER, wire.TAP_MAC, PREFIX, 255) if valid
        else (INVALID_ROUTER, wire.ALT_MAC, INVALID_PREFIX, 64)
    )
    header = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, router_lifetime, 0, 0)
    pio = struct.pack("!BBBBIII", 3, 4, 64, 0xc0, prefix_lifetime, prefix_lifetime, 0)
    pio += prefix.network_address.packed
    body = header + b"\x01\x01" + sender + pio
    return nd_frame(router.packed, ALL_NODES, sender, multicast_mac(ALL_NODES),
                    body, hop_limit=hop_limit)


class Ipv6Peer(wire.WirePeer):
    def __init__(self, listener, tap_fd):
        super().__init__(listener, tap_fd, dhcp.PeerEvents("controlled IPv6 peer"), DHCP_LEASE, "renew")
        self.dad_address = None
        self.dad_started = None
        self.dad_seen = threading.Event()
        self.guest_na_seen = threading.Event()
        self.allow_neighbor = threading.Event()
        self.require_silent_tcp = threading.Event()
        self.router_block_after = None
        self.prefix_block_after = None

    def guest_frame(self, frame):
        if frame[12:14] != ETH_IPV6:
            return super().guest_frame(frame)
        if (len(frame) < 54 or frame[6:12] != wire.GUEST_MAC or frame[14] >> 4 != 6
                or len(frame) != 54 + struct.unpack_from("!H", frame, 18)[0]):
            raise RuntimeError("invalid guest IPv6 Ethernet or payload length")
        source, destination = frame[22:38], frame[38:54]
        protocol, payload = frame[20], frame[54:]
        if protocol == ICMP6:
            return self.guest_nd(frame, source, destination, payload)
        if protocol != TCP:
            raise RuntimeError(f"unexpected guest IPv6 next header {protocol}")
        if (len(payload) < 20 or source != self.dad_address or frame[:6] != wire.TAP_MAC
                or destination not in (HOST.packed, OFF_LINK_HOST.packed)
                or upper_checksum(source, destination, TCP, payload)):
            raise RuntimeError("invalid guest IPv6 TCP tuple or checksum")
        sample = time.monotonic()
        if self.require_silent_tcp.is_set():
            raise RuntimeError("guest accepted a malformed Neighbor Advertisement")
        if self.prefix_block_after is not None and sample >= self.prefix_block_after:
            raise RuntimeError("guest sent TCP from an expired IPv6 prefix")
        if (destination == OFF_LINK_HOST.packed and self.router_block_after is not None
                and sample >= self.router_block_after):
            raise RuntimeError("guest sent off-link TCP through an expired router")
        self.tcp_trace.record(frame, "guest-to-tap", sample)
        os.write(self.tap_fd, frame)
        return None

    def guest_nd(self, frame, source, destination, payload):
        if (frame[21] != 255 or len(payload) < 24 or payload[1]
                or payload[0] not in (NS, NA) or upper_checksum(source, destination, ICMP6, payload)):
            raise RuntimeError("invalid guest Neighbor Discovery message")
        target = payload[8:24]
        if payload[0] == NA:
            if (source != self.dad_address or target != source or destination != HOST.packed
                    or frame[:6] != wire.TAP_MAC or payload[4:8] != b"\x60\0\0\0"
                    or payload[24:] != b"\x02\x01" + wire.GUEST_MAC):
                raise RuntimeError("guest Neighbor Advertisement does not match the requested address")
            self.events.record("guest NA")
            self.guest_na_seen.set()
            return None
        if payload[4:8] != bytes(4):
            raise RuntimeError("guest Neighbor Solicitation has nonzero reserved field")
        if destination == solicited_node(target):
            expected_mac = multicast_mac(destination)
        elif destination == target and source != ZERO:
            expected_mac = wire.TAP_MAC
        else:
            raise RuntimeError("guest Neighbor Solicitation destination does not match target")
        if frame[:6] != expected_mac:
            raise RuntimeError("guest Neighbor Solicitation Ethernet destination is invalid")
        if source == ZERO:
            if payload[24:] or (self.dad_address is not None and self.dad_address != target):
                raise RuntimeError("inconsistent guest DAD probe")
            self.dad_address = require_slaac(target).packed
            if self.dad_started is None:
                self.dad_started = time.monotonic()
            self.dad_seen.set()
            self.events.record("DAD")
            return None
        if (source != self.dad_address or target not in (HOST.packed, ROUTER.packed)
                or payload[24:] != b"\x01\x01" + wire.GUEST_MAC):
            raise RuntimeError("guest address resolution used the wrong source, target, or MAC")
        valid = self.allow_neighbor.is_set()
        self.events.record(("valid " if valid else "malformed ") +
                           ("router NA" if target == ROUTER.packed else "host NA"))
        return advertisement(target, source, valid=valid)


def ip_command(*args):
    subprocess.run(("ip", *args), check=True, timeout=5)


def configure_host(guest):
    # The fixture verifies a real guest NA separately. A permanent neighbor
    # lets TCP tests control the guest's independent resolution of the host.
    ip_command("-6", "address", "add", f"{HOST}/64", "dev", "k18-tap", "nodad")
    ip_command("-6", "address", "add", f"{OFF_LINK_HOST}/128", "dev", "k18-tap", "nodad")
    ip_command("-6", "neigh", "replace", str(guest), "lladdr", wire.GUEST_MAC.hex(":"),
               "nud", "permanent", "dev", "k18-tap")


def ipv6_socket(source, guest, timeout):
    raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        raw.settimeout(timeout)
        raw.bind((str(source), 0))
        raw.connect((str(guest), 443))
    except BaseException:
        raw.close()
        raise
    return raw


@contextmanager
def tls_over_ipv6(context, source, guest):
    with ipv6_socket(source, guest, 6) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as client:
            yield client


def reject_malformed_neighbor(peer, guest):
    # An actual TCP SYN queues guest neighbor discovery. A bad-hop-limit
    # advertisement cannot reach the TCP handshake or create a mapping.
    peer.require_silent_tcp.set()
    try:
        try:
            with ipv6_socket(HOST, guest, 1.5):
                raise RuntimeError("TCP connected despite malformed neighbor information")
        except TimeoutError:
            peer.events.wait("malformed host NA", timeout=0.5)
            peer.events.check()
    finally:
        peer.require_silent_tcp.clear()
    peer.allow_neighbor.set()


def require_dad_silence(peer, guest):
    """Query the candidate several times during the required quiet interval."""
    if peer.dad_started is None:
        raise RuntimeError("missing on-wire DAD timestamp")
    frame = solicitation(HOST.packed, guest.packed, wire.TAP_MAC)

    def wait_silent_until(deadline):
        remaining = max(0, deadline - time.monotonic())
        if peer.guest_na_seen.wait(remaining):
            raise RuntimeError("guest advertised the address before DAD completed")
        peer.events.check()

    for elapsed in (0.10, 0.35, 0.65):
        wait_silent_until(peer.dad_started + elapsed)
        if peer.inject(frame) >= peer.dad_started + 0.85:
            raise RuntimeError("early address query missed the DAD observation window")
    # A late reply to an early query is also invalid. The positive query
    # below is sent only after the one-second wait plus modest host margin.
    wait_silent_until(peer.dad_started + 1.2)


def exercise(process, peer, cafile, timeout):
    wait_for_https(process, timeout)
    # Use a separate live router identity and prefix so a partial apply would
    # block the later valid first-router exchange even without emitting DAD.
    peer.inject(router_advertisement(30, 60, valid=False))
    if peer.dad_seen.wait(0.35):
        raise RuntimeError("guest accepted a Router Advertisement with the wrong hop limit")
    peer.events.check()
    peer.inject(router_advertisement(30, 60))
    guest = wait_address(peer, 5)
    require_dad_silence(peer, guest)
    configure_host(guest)
    peer.inject(solicitation(HOST.packed, guest.packed, wire.TAP_MAC))
    peer.events.wait("guest NA", timeout=2)
    print(f"strict QEMU IPv6: DAD and guest NA passed for {guest}", flush=True)
    reject_malformed_neighbor(peer, guest)
    print("strict QEMU IPv6: malformed RA and NA rejected", flush=True)

    context = ssl.create_default_context(cafile=str(cafile))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    with tls_over_ipv6(context, HOST, guest) as client:
        request_page(client, head_only=False)
        request_page(client, head_only=True)
        # Complete TLS close_notify before changing TCP peers. A bare FIN
        # would leave this single-connection application awaiting its TLS close.
        with client.unwrap() as connection:
            connection.shutdown(socket.SHUT_WR)
    peer.events.wait("valid host NA", timeout=1)
    print("strict QEMU IPv6: on-link TLS GET and HEAD passed", flush=True)

    lifetime = 4
    with tls_over_ipv6(context, OFF_LINK_HOST, guest) as client:
        request_page(client, head_only=False)
        request_page(client, head_only=True)
        peer.events.wait("valid router NA", timeout=1)
        accepted = peer.inject(router_advertisement(lifetime, 30))
        peer.router_block_after = accepted + lifetime + 0.25
        time.sleep(max(0, peer.router_block_after - time.monotonic()))
        dhcp.probe_stale_connection(client)
        peer.events.check()
    print("strict QEMU IPv6: expired router stopped off-link TLS output", flush=True)

    with tls_over_ipv6(context, HOST, guest) as client:
        request_page(client, head_only=True)
        accepted = peer.inject(router_advertisement(0, lifetime))
        peer.prefix_block_after = accepted + lifetime + 0.25
        time.sleep(max(0, peer.prefix_block_after - time.monotonic()))
        dhcp.probe_stale_connection(client)
        peer.events.check()
    print("strict QEMU IPv6: expired prefix stopped on-link TLS output", flush=True)

    with socket.create_connection((socket.inet_ntoa(wire.GUEST), 443), timeout=6) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as client:
            request_page(client, head_only=False)
            request_page(client, head_only=True)
    peer.events.check()
    return guest


def run(strict_qemu, firmware_code, firmware_vars, *, openssl="openssl", cpu="neoverse-n2",
        startup_timeout=30):
    if set(name for _, name in socket.if_nameindex()) != {"lo"}:
        raise RuntimeError("IPv6 acceptance requires a fresh private network namespace")
    with https.product_fixture(openssl) as (efi, kernel, cafile, _):
        with dhcp.private_wire_guest(efi, kernel, strict_qemu, firmware_code, firmware_vars,
                                     Ipv6Peer, startup_timeout, cpu) as (process, peer, _):
            try:
                address = exercise(process, peer, cafile, startup_timeout)
            except (OSError, RuntimeError) as error:
                peer.events.check()
                raise RuntimeError(f"IPv6 HTTPS fixture: {error}") from error
    return f"strict QEMU IPv6 HTTPS: DAD, ND, GET/HEAD, router and prefix expiry, IPv4 fallback ({address})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-qemu", required=True)
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=dhcp.positive_seconds, default=30)
    parser.add_argument("--cpu", default="neoverse-n2")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    try:
        print(run(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                  openssl=args.openssl, cpu=args.cpu, startup_timeout=args.startup_timeout))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
