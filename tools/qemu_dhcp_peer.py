# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""DHCP server and Ethernet bridge for the private QEMU acceptance network."""

from contextlib import contextmanager
import os
import selectors
import socket
import struct
import subprocess
import threading
import time


PRIMARY = socket.inet_aton("192.0.2.2")
ALTERNATE = socket.inet_aton("192.0.2.3")
GUEST = socket.inet_aton("192.0.2.15")
BROADCAST = b"\xff" * 4
BROADCAST_MAC = b"\xff" * 6
GUEST_MAC = bytes.fromhex("525400123456")
TAP_MAC = bytes.fromhex("020000000001")
PRIMARY_MAC = bytes.fromhex("020000000002")
ALT_MAC = bytes.fromhex("020000000003")
COOKIE = bytes.fromhex("63825363")
FRAME_LIMIT = 1514
TCP_TRACE_LIMIT = 8192


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def options(data):
    """Read distinct DHCP options through the required End marker."""
    result = {}
    while data:
        tag, data = data[0], data[1:]
        if tag == 255:
            return result
        if tag == 0:
            continue
        if not data or data[0] >= len(data) or tag in result:
            break
        size, data = data[0], data[1:]
        result[tag], data = data[:size], data[size:]
    raise RuntimeError("malformed guest DHCP options")


def request(frame, *, guest_address=GUEST):
    """Return validated request class and payload, or None for non-DHCP frames."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:34]
    udp = frame[34:]
    if ip[9] != 17 or udp[2:4] != b"\x00\x43":
        return None
    ip_length = struct.unpack_from("!H", ip, 2)[0]
    src, dst = ip[12:16], ip[16:20]
    udp_length = struct.unpack_from("!H", udp, 4)[0]
    udp = udp[:udp_length]
    if (ip[0] != 0x45 or not 248 <= udp_length == len(udp) == ip_length - 20
            or checksum(ip) or udp[:2] != b"\x00\x44" or udp[6:8] == b"\0\0"
            or checksum(src + dst + struct.pack("!BBH", 0, 17, udp_length) + udp)
            or frame[6:12] != GUEST_MAC):
        raise RuntimeError("guest DHCP IPv4/UDP checksum, size, port, or Ethernet source is invalid")
    packet = udp[8:]
    if (packet[:4] != b"\x01\x01\x06\0" or packet[24:28] != bytes(4)
            or packet[28:34] != GUEST_MAC or packet[236:240] != COOKIE):
        raise RuntimeError("invalid guest DHCP BOOTP header")
    values = options(packet[240:])
    msg = values.get(53)
    address = packet[12:16]
    if ((frame[:6], src, dst, address) == (BROADCAST_MAC, bytes(4), BROADCAST, bytes(4))
            and packet[10:12] == b"\x80\x00"):
        if msg == b"\x01" and 50 not in values and 54 not in values:
            return "discover", packet
        if msg == b"\x03" and values.get(50) == guest_address and values.get(54) == PRIMARY:
            return "acquire request", packet
    if (msg == b"\x03" and src == address == guest_address and 50 not in values and 54 not in values
            and packet[10:12] == bytes(2)):
        if frame[:6] == PRIMARY_MAC and dst == PRIMARY:
            return "renew request", packet
        if frame[:6] == BROADCAST_MAC and dst == BROADCAST:
            return "rebind request", packet
    raise RuntimeError("incorrect addressing or DHCP options in guest request")


def reply(packet, message, lease, server=PRIMARY, *, broadcast=False, guest_address=GUEST):
    bootp = bytearray(240)
    bootp[:12] = b"\x02" + packet[1:12]
    if message != 6:
        bootp[16:20] = guest_address
    bootp[28:34] = GUEST_MAC
    bootp[236:240] = COOKIE
    bootp.extend(bytes((53, 1, message, 54, 4)) + server)
    if message != 6:
        for tag, value in ((1, b"\xff\xff\xff\x00"), (3, PRIMARY),
                           *((tag, struct.pack("!I", value))
                             for tag, value in zip((51, 58, 59), lease))):
            bootp.extend(bytes((tag, 4)) + value)
    bootp.append(255)
    bootp.extend(bytes(max(0, 300 - len(bootp))))
    dst = BROADCAST if broadcast else guest_address
    dst_mac = BROADCAST_MAC if broadcast else GUEST_MAC
    src_mac = PRIMARY_MAC if server == PRIMARY else ALT_MAC
    length = len(bootp) + 8
    udp = struct.pack("!HHHH", 67, 68, length, 0) + bootp
    udp_sum = checksum(server + dst + struct.pack("!BBH", 0, 17, length) + udp)
    udp = udp[:6] + struct.pack("!H", udp_sum or 0xffff) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length + 20, 0, 0, 64, 17, 0, server, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + udp


@contextmanager
def tap(*, guest_addresses=(GUEST,)):
    # Linux if_tun.h: TUNSETIFF, IFF_TAP | IFF_NO_PI. The caller enters an
    # unshared network namespace before opening the endpoint.
    import fcntl

    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", b"k18-tap", 0x1002))
        for arguments in (
            ("link", "set", "dev", "k18-tap", "addrgenmode", "none"),
            ("link", "set", "dev", "k18-tap", "address", TAP_MAC.hex(":"), "up"),
            ("address", "add", "192.0.2.1/24", "dev", "k18-tap"),
        ):
            subprocess.run(("ip", *arguments), check=True, timeout=5)
        # The fixture already knows this VM's addresses and MAC.
        # This does not populate the guest's separate T1 ARP cache.
        for address in guest_addresses:
            subprocess.run(("ip", "neigh", "replace", socket.inet_ntoa(address), "lladdr",
                            GUEST_MAC.hex(":"), "nud", "permanent", "dev", "k18-tap"),
                           check=True, timeout=5)
        yield fd
    finally:
        os.close(fd)


def tcp_from_guest(frame):
    return (len(frame) >= 54 and frame[12:14] == b"\x08\x00"
            and frame[23] == 6 and frame[26:30] == GUEST)


def tcp_observation(frame, direction, timestamp=None):
    """Decode a bounded Ethernet IPv4/IPv6 TCP observation for harness evidence."""
    if len(frame) < 14:
        return None
    ether_type = frame[12:14]
    if ether_type == b"\x08\x00":
        if len(frame) < 34 or frame[14] >> 4 != 4:
            return None
        ihl = (frame[14] & 0x0f) * 4
        total = struct.unpack_from("!H", frame, 16)[0]
        fragment = struct.unpack_from("!H", frame, 20)[0]
        if (ihl < 20 or total < ihl + 20 or len(frame) < 14 + total
                or frame[23] != 6 or fragment & 0x3fff):
            return None
        family, source, destination = 4, frame[26:30], frame[30:34]
        offset, end = 14 + ihl, 14 + total
    elif ether_type == b"\x86\xdd":
        if len(frame) < 14 + 40 or frame[14] >> 4 != 6:
            return None
        payload = struct.unpack_from("!H", frame, 18)[0]
        if frame[20] != 6 or len(frame) < 14 + 40 + payload:
            return None
        family, source, destination = 6, frame[22:38], frame[38:54]
        offset, end = 54, 54 + payload
    else:
        return None
    if end - offset < 20:
        return None
    source_port, destination_port = struct.unpack_from("!HH", frame, offset)
    sequence, acknowledgment = struct.unpack_from("!II", frame, offset + 4)
    advertised_window, = struct.unpack_from("!H", frame, offset + 14)
    data_offset = (frame[offset + 12] >> 4) * 4
    if data_offset < 20 or offset + data_offset > end:
        return None
    flags = frame[offset + 13]
    return {
        "family": family,
        "source": source,
        "source_port": source_port,
        "destination": destination,
        "destination_port": destination_port,
        "direction": direction,
        "flags": flags,
        "sequence": sequence,
        "acknowledgment": acknowledgment,
        "advertised_window": advertised_window,
        "payload_bytes": end - (offset + data_offset),
        "timestamp": time.monotonic() if timestamp is None else timestamp,
    }


class TcpTupleTrace:
    """Thread-safe SYN/SYN-ACK/FIN/RST trace used only by host acceptance tests."""
    def __init__(self):
        self._lock = threading.Lock()
        self._observations = []

    def record(self, frame, direction, timestamp=None):
        event = tcp_observation(frame, direction, timestamp)
        if event is None:
            return None
        with self._lock:
            if len(self._observations) >= TCP_TRACE_LIMIT:
                raise RuntimeError("test TCP tuple trace exceeded its bounded capacity")
            self._observations.append(event)
        return event

    def snapshot(self):
        """Return a bounded immutable copy for acceptance failure diagnostics."""
        with self._lock:
            return tuple(dict(event) for event in self._observations)

    def active(self, at):
        with self._lock:
            events = tuple(self._observations)
        states = {}
        for event in events:
            if event["timestamp"] > at:
                continue
            direct = (event["family"], event["source"], event["source_port"],
                      event["destination"], event["destination_port"])
            reverse = (event["family"], event["destination"], event["destination_port"],
                       event["source"], event["source_port"])
            flags = event["flags"]
            if flags & 0x02 and not flags & 0x10:
                key, packet_direction = direct, "client-to-server"
            elif direct in states:
                key, packet_direction = direct, "client-to-server"
            else:
                key, packet_direction = reverse, "server-to-client"
            state = states.setdefault(key, {"syn": None, "synack": None,
                                            "fin": set(), "rst": None})
            if flags & 0x02 and not flags & 0x10:
                state["syn"] = event["timestamp"]
            elif flags & 0x12 == 0x12:
                state["synack"] = event["timestamp"]
            if flags & 0x01:
                state["fin"].add(packet_direction)
            if flags & 0x04:
                state["rst"] = event["timestamp"]
        return tuple(key for key, state in states.items()
                     if state["syn"] is not None and state["synack"] is not None
                     and state["rst"] is None and len(state["fin"]) < 2)

    def assert_overlap(self, at, minimum=2):
        active = self.active(at)
        if len(active) < minimum:
            raise RuntimeError(
                f"expected {minimum} overlapping established TCP tuples at {at:.6f}; "
                f"observed {len(active)} active tuples: {active!r}"
            )
        return active


def pure_tcp_ack(frame):
    return (len(frame) >= 54 and frame[12:14] == b"\x08\x00" and frame[14] == 0x45
            and frame[23] == 6 and frame[30:34] == GUEST and frame[36:38] == b"\x01\xbb"
            and frame[47] == 0x10
            and struct.unpack_from("!H", frame, 16)[0] == 20 + (frame[46] >> 4) * 4)


def arp_response(frame):
    if (len(frame) < 42 or frame[12:14] != b"\x08\x06"
            or frame[38:42] != PRIMARY):
        return None
    if (frame[:12] != BROADCAST_MAC + GUEST_MAC
            or frame[14:22] != bytes.fromhex("0001080006040001")
            or frame[22:38] != GUEST_MAC + GUEST + bytes(6)):
        raise RuntimeError("invalid guest ARP request for the DHCP server")
    return (GUEST_MAC + PRIMARY_MAC + bytes.fromhex("08060001080006040002")
            + PRIMARY_MAC + PRIMARY + GUEST_MAC + GUEST)


def calibrate_cutoff(acquired_at, rebinding_at, lease):
    lease_seconds, _, t2 = lease
    if abs(rebinding_at - (acquired_at + t2)) > 0.25:
        raise RuntimeError("T2 wire timestamp disagrees with the acquisition clock by over 250 ms")
    # The first selecting REQUEST establishes lease_start. The first T2
    # broadcast confirms that guest time is tracking this host clock. Allow
    # 180 ms for packet delivery/serial scheduling on either side. Even at
    # the maximum drift the upper bound is 570 ms before nominal expiry.
    start = acquired_at + lease_seconds - 1
    corroborated = rebinding_at + lease_seconds - 1 - t2
    return min(start, corroborated) - 0.18, max(start, corroborated) + 0.18


class WirePeer:
    def __init__(self, listener, tap_fd, events, lease, scenario):
        self.listener = listener
        self.tap_fd = tap_fd
        self.events = events
        self.connection = None
        self.send_lock = threading.Lock()
        self.lease = lease
        self.scenario = scenario
        self.stop = threading.Event()
        self.drop_acks = threading.Event()
        self.terminal = threading.Event()
        self.acquired_at = None
        self.cutoff_window = None
        self.selected_xid = None
        self.renewed = False
        self.tcp_trace = TcpTupleTrace()

    def assert_tcp_overlap(self, at, minimum=2):
        """Require distinct established tuples still open at a host timestamp."""
        return self.tcp_trace.assert_overlap(at, minimum)

    def guest_frame(self, frame):
        self.tcp_trace.record(frame, "guest-to-tap")
        arp = arp_response(frame)
        if arp is not None:
            self.events.record("DHCP server ARP request")
            return arp
        parsed = request(frame)
        if parsed is None:
            cutoff_reached = (self.cutoff_window is not None
                              and time.monotonic() >= self.cutoff_window[1])
            if tcp_from_guest(frame) and (cutoff_reached or self.terminal.is_set()):
                raise RuntimeError("guest emitted stale-IP TCP at the lease cutoff or after terminal loss")
            os.write(self.tap_fd, frame)
            return None
        event, packet = parsed
        if event == "discover":
            self.events.record(event)
            self.selected_xid = packet[4:8]
            return reply(packet, 2, self.lease, broadcast=True)
        if event == "acquire request":
            if self.selected_xid != packet[4:8]:
                raise RuntimeError("DHCP selection changed transaction ID")
            self.acquired_at = time.monotonic()
            self.events.record(event)
            return reply(packet, 5, self.lease, broadcast=True)
        if self.acquired_at is None:
            raise RuntimeError("guest maintained a DHCP lease before acquiring it")
        if self.renewed:
            return None
        now = time.monotonic()
        elapsed = now - self.acquired_at
        _, t1, t2 = self.lease
        if event == "renew request" and not t1 - 0.3 <= elapsed < t2 + 0.3:
            raise RuntimeError(f"guest T1 request outside renewal window ({elapsed:.3f}s)")
        if event == "rebind request" and elapsed < t2 - 0.3:
            raise RuntimeError(f"guest T2 request before rebinding window ({elapsed:.3f}s)")
        if (event == "rebind request" and self.scenario.startswith("expiry")
                and self.cutoff_window is None):
            self.cutoff_window = calibrate_cutoff(self.acquired_at, now, self.lease)
        self.events.record(event)
        if event == "renew request" and self.scenario in ("renew", "nak"):
            self.renewed = True
            if self.scenario == "nak":
                return reply(packet, 6, self.lease, broadcast=True)
            return reply(packet, 5, (120, 60, 100))
        if event == "rebind request" and self.scenario == "rebind":
            self.renewed = True
            return reply(packet, 5, (120, 60, 100), ALTERNATE)
        return None

    def send_frame(self, connection, frame):
        if not 14 <= len(frame) <= FRAME_LIMIT:
            raise RuntimeError("invalid private Ethernet frame length")
        with self.send_lock:
            connection.sendall(struct.pack("!I", len(frame)) + frame)
            return time.monotonic()

    def inject(self, frame):
        """Send an owned fixture frame without interleaving stream records."""
        connection = self.connection
        if connection is None:
            raise RuntimeError("private guest Ethernet connection is not ready")
        return self.send_frame(connection, frame)

    def bridge(self):
        try:
            connection, _ = self.listener.accept()
            with connection, selectors.DefaultSelector() as selector:
                connection.settimeout(1)
                self.connection = connection
                selector.register(connection, selectors.EVENT_READ, "guest")
                selector.register(self.tap_fd, selectors.EVENT_READ, "tap")
                buffer = bytearray()
                while not self.stop.is_set():
                    for key, _ in selector.select(0.1):
                        if key.data == "tap":
                            frame = os.read(self.tap_fd, FRAME_LIMIT + 1)
                            if len(frame) > FRAME_LIMIT:
                                raise RuntimeError("oversized private TAP frame")
                            self.tcp_trace.record(frame, "tap-to-guest")
                            if self.drop_acks.is_set() and pure_tcp_ack(frame):
                                self.events.record("TCP ACK withheld")
                            else:
                                self.send_frame(connection, frame)
                        else:
                            data = connection.recv(4096)
                            if not data:
                                raise RuntimeError("QEMU closed the private Ethernet stream")
                            buffer.extend(data)
                            while len(buffer) >= 4:
                                size = struct.unpack_from("!I", buffer)[0]
                                if not 14 <= size <= FRAME_LIMIT:
                                    raise RuntimeError("invalid QEMU Ethernet frame length")
                                if len(buffer) < size + 4:
                                    break
                                response = self.guest_frame(bytes(buffer[4:size + 4]))
                                del buffer[:size + 4]
                                if response is not None:
                                    self.send_frame(connection, response)
        except (OSError, RuntimeError) as error:
            if not self.stop.is_set():
                self.events.fail(error)
        finally:
            self.connection = None
