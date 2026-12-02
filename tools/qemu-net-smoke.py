#!/usr/bin/env python3
"""Smoke-test virtio-net MMIO RX echo through QEMU's UDP socket backend."""

import argparse
import gzip
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

READY = b"K18 ARM virtio ready\r\n"
ECHOED = b"K18 ARM virtio echo queued\r\n"
MARKER = b"K18ARM-TEST-FRAME"
GUEST_MAC = bytes.fromhex("525400123456")
SERVER_MAC = bytes.fromhex("020000000001")
HOST_MAC = bytes.fromhex("020000000099")
SERVER_IP = 0xC0000201
GUEST_IP = 0xC0000237
HOST_IP = 0xC0000263
GUEST_IPV6 = bytes.fromhex("20010db8000000000000000000000055")
HOST_IPV6 = bytes.fromhex("20010db8000000000000000000000063")
CLIENT_PORT = 12345


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_frame(destination):
    source = bytes((0x02, 0x18, 0, 0, 0, 1))
    packet = destination + source + bytes((0x88, 0xb5)) + MARKER
    return packet + bytes(max(0, 60 - len(packet)))


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def ethernet(dst, src, ethertype, payload):
    return dst + src + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, protocol, payload, ident=1):
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                                   0, 64, protocol, 0, src.to_bytes(4, "big"), dst.to_bytes(4, "big")))
    struct.pack_into("!H", header, 10, checksum(bytes(header)))
    return bytes(header) + payload


def udp_frame(dst_mac, src_mac, src_ip, dst_ip, src_port, dst_port, payload):
    length = 8 + len(payload)
    datagram = struct.pack("!HHHH", src_port, dst_port, length, 0) + payload
    return ethernet(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 17, datagram))


def tcp_checksum(src, dst, segment):
    pseudo = src.to_bytes(4, "big") + dst.to_bytes(4, "big") + b"\0\x06" + struct.pack("!H", len(segment))
    return checksum(pseudo + segment)


def tcp6_checksum(src, dst, segment):
    pseudo = src + dst + struct.pack("!I", len(segment)) + b"\0\0\0\x06"
    return checksum(pseudo + segment)


def tcp_frame(dst_mac, src_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
              payload=b"", options=b"", window=4096):
    options += b"\0" * ((-len(options)) % 4)
    offset = (20 + len(options)) // 4
    header = bytearray(struct.pack("!HHII BBHHH", src_port, dst_port, seq, ack,
                                   offset << 4, flags, window, 0, 0) + options)
    segment = header + payload
    struct.pack_into("!H", segment, 16, tcp_checksum(src_ip, dst_ip, bytes(segment)))
    return ethernet(dst_mac, src_mac, 0x0800, ipv4(src_ip, dst_ip, 6, bytes(segment)))


def ipv6(src, dst, next_header, payload, hop_limit=64):
    if len(src) != 16 or len(dst) != 16 or len(payload) > 1500 - 40:
        raise ValueError("invalid IPv6 packet size or address")
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header,
                         hop_limit, src, dst)
    return header + payload


def tcp6_frame(dst_mac, src_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
               payload=b"", options=b""):
    options += b"\0" * ((-len(options)) % 4)
    offset = (20 + len(options)) // 4
    segment = bytearray(struct.pack("!HHII BBHHH", src_port, dst_port, seq, ack,
                                    offset << 4, flags, 4096, 0, 0) + options + payload)
    struct.pack_into("!H", segment, 16, tcp6_checksum(src_ip, dst_ip, bytes(segment)))
    return ethernet(dst_mac, src_mac, 0x86DD,
                    ipv6(src_ip, dst_ip, 6, bytes(segment)))


def tcp6_fields(frame):
    if len(frame) < 14 + 40 + 20 or frame[12:14] != b"\x86\xdd":
        return None
    ip = frame[14:]
    if ip[0] >> 4 != 6 or ip[6] != 6:
        return None
    payload_len = struct.unpack_from("!H", ip, 4)[0]
    if payload_len < 20 or payload_len > len(ip) - 40:
        return None
    source, destination = ip[8:24], ip[24:40]
    segment = ip[40:40 + payload_len]
    if tcp6_checksum(source, destination, segment) != 0:
        return None
    header_len = (segment[12] >> 4) * 4
    if header_len < 20 or header_len > len(segment):
        return None
    source_port, destination_port, seq, ack = struct.unpack_from("!HHII", segment)
    return source_port, destination_port, seq, ack, segment[13], segment[header_len:]


def bootp_message(kind, xid, mac, lease=60, t1=None, t2=None, flags=0):
    packet = bytearray(240)
    packet[0:3] = b"\x02\x01\x06"
    struct.pack_into("!I", packet, 4, xid)
    struct.pack_into("!H", packet, 10, flags)
    packet[16:20] = GUEST_IP.to_bytes(4, "big")
    packet[28:34] = mac
    packet[236:240] = b"\x63\x82\x53\x63"
    options = bytes((53, 1, kind, 54, 4)) + SERVER_IP.to_bytes(4, "big")
    options += bytes((1, 4, 255, 255, 255, 0, 3, 4)) + SERVER_IP.to_bytes(4, "big")
    options += bytes((51, 4)) + struct.pack("!I", lease)
    if t1 is not None:
        options += bytes((58, 4)) + struct.pack("!I", t1)
    if t2 is not None:
        options += bytes((59, 4)) + struct.pack("!I", t2)
    options += b"\xff"
    return bytes(packet) + options


def parse_dhcp_frame(frame):
    if len(frame) < 14 + 20 + 8 + 240 or frame[12:14] != b"\x08\0":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl + 8 or ip[9] != 17:
        return None
    ip_length = struct.unpack_from("!H", ip, 2)[0]
    if ip_length < ihl + 8 or ip_length > len(ip):
        return None
    udp = ip[ihl:]
    udp_length = struct.unpack_from("!H", udp, 4)[0]
    if (struct.unpack_from("!HH", udp) != (68, 67) or udp_length < 8 + 240 or
            udp_length > ip_length - ihl):
        return None
    bootp = udp[8:]
    if bootp[236:240] != b"\x63\x82\x53\x63" or bootp[28:34] != GUEST_MAC:
        return None
    options = {}
    i = 240
    end = False
    while i < udp_length - 8:
        code = bootp[i]
        i += 1
        if code == 255:
            end = True
            break
        if code == 0:
            continue
        if i >= udp_length - 8:
            return None
        length = bootp[i]
        i += 1
        if length > udp_length - 8 - i or code in options:
            return None
        options[code] = bootp[i:i + length]
        i += length
    if not end or 53 not in options or len(options[53]) != 1:
        return None
    return {
        "xid": struct.unpack_from("!I", bootp, 4)[0],
        "message_type": options[53][0],
        "ciaddr": int.from_bytes(bootp[12:16], "big"),
        "flags": struct.unpack_from("!H", bootp, 10)[0],
        "options": options,
        "eth_dst": frame[:6],
        "eth_src": frame[6:12],
        "src_ip": int.from_bytes(ip[12:16], "big"),
        "dst_ip": int.from_bytes(ip[16:20], "big"),
    }


def dhcp_type(frame):
    fields = parse_dhcp_frame(frame)
    if fields is None:
        return None
    return fields["xid"], fields["message_type"]


def classify_dhcp_renewal(fields):
    if (not fields or fields["message_type"] != 3 or fields["ciaddr"] != GUEST_IP or
            fields["src_ip"] != GUEST_IP or fields["eth_src"] != GUEST_MAC or
            50 in fields["options"] or 54 in fields["options"]):
        return None
    broadcast = fields["flags"] & 0x8000
    if broadcast:
        if fields["eth_dst"] == b"\xff" * 6 and fields["dst_ip"] == 0xFFFFFFFF:
            return "rebinding"
        return None
    if fields["eth_dst"] == SERVER_MAC and fields["dst_ip"] == SERVER_IP:
        return "renewing"
    return None


def tcp_fields(frame):
    if len(frame) < 54 or frame[12:14] != b"\x08\0":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    if ip[9] != 6 or len(ip) < ihl + 20:
        return None
    tcp = ip[ihl:]
    sport, dport, seq, ack = struct.unpack_from("!HHII", tcp)
    hlen = (tcp[12] >> 4) * 4
    if hlen < 20 or hlen > len(tcp):
        return None
    return sport, dport, seq, ack, tcp[13], tcp[hlen:]


def run(image, qemu, firmware, variables, timeout, cpu):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        host_port = endpoint.getsockname()[1]
        guest_port = free_udp_port()
        endpoint.setblocking(False)
        with tempfile.TemporaryDirectory(prefix="k18-arm-net-") as directory:
            writable_vars = Path(directory) / "vars.fd"
            shutil.copyfile(variables, writable_vars)
            command = [
                qemu, "-machine", "virt,acpi=off", "-cpu", cpu, "-m", "256M",
                "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                "-global", "virtio-mmio.force-legacy=off",
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
                "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
                "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
                "-device", "virtio-blk-device,drive=disk",
                "-device", "virtio-rng-device",
                "-netdev", f"socket,id=net0,udp=127.0.0.1:{host_port},localaddr=127.0.0.1:{guest_port}",
                "-device", "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
            ]
            with subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            ) as process, selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "serial")
                selector.register(endpoint, selectors.EVENT_READ, "ethernet")
                deadline = time.monotonic() + timeout
                output = bytearray()
                expected = None
                echo_serial = False
                echo_packet = False
                received_packets = 0
                sent_at = 0.0
                try:
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(f"QEMU exited before frame echo (status {process.returncode})")
                        for key, _ in selector.select(min(0.1, max(0.0, deadline - time.monotonic()))):
                            if key.data == "serial":
                                chunk = os.read(process.stdout.fileno(), 4096)
                                if not chunk:
                                    raise RuntimeError("QEMU serial output ended before frame echo")
                                output.extend(chunk)
                                sys.stdout.buffer.write(chunk)
                                sys.stdout.buffer.flush()
                                if READY in output and expected is None:
                                    expected = test_frame(GUEST_MAC)
                                if ECHOED in output:
                                    echo_serial = True
                                if b"T2\r\n" in output:
                                    raise RuntimeError(
                                        "QEMU RX header failure: modern 12-byte header reports "
                                        "num_buffers=0 with MRG_RXBUF unselected; host-observed "
                                        f"RX echo is unverified (host_datagrams={received_packets})"
                                    )
                            else:
                                packet, _ = endpoint.recvfrom(2048)
                                received_packets += 1
                                if expected is not None and packet == expected:
                                    echo_packet = True
                        if expected is not None and not echo_packet and time.monotonic() - sent_at >= 0.1:
                            endpoint.sendto(expected, ("127.0.0.1", guest_port))
                            sent_at = time.monotonic()
                        if echo_packet and echo_serial:
                            return
                    raise RuntimeError(
                        f"frame echo timeout (serial={echo_serial}, packet={echo_packet}, "
                        f"device_ready={expected is not None}, host_datagrams={received_packets})"
                    )
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()


def run_protocol(image, qemu, firmware, variables, timeout, cpu, renewal=False, ipv6_only=False,
                 http_service=False, cpus=1, http_method="GET", http_path="/",
                 http_status=200, http_expected=None, http_gzip=False,
                 http_slow_prefix=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        host_port = endpoint.getsockname()[1]
        guest_port = free_udp_port()
        endpoint.setblocking(False)
        with tempfile.TemporaryDirectory(prefix="k18-arm-protocol-") as directory:
            writable_vars = Path(directory) / "vars.fd"
            shutil.copyfile(variables, writable_vars)
            command = [
                qemu, "-machine", "virt,acpi=off", "-cpu", cpu, "-smp", str(cpus), "-m", "256M",
                "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                "-global", "virtio-mmio.force-legacy=off",
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
                "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
                "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
                "-device", "virtio-blk-device,drive=disk",
                "-device", "virtio-rng-device",
                "-netdev", f"socket,id=net0,udp=127.0.0.1:{host_port},localaddr=127.0.0.1:{guest_port}",
                "-device", "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
            ]
            with subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            ) as process, selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "serial")
                selector.register(endpoint, selectors.EVENT_READ, "ethernet")
                deadline = time.monotonic() + timeout
                output = bytearray()
                xid = None
                offered = False
                acknowledged = False
                renewal_t1_seen = False
                renewal_t2_seen = False
                renewal_t2_acked = False
                renewal_after_rebind_seen = False
                renewal_t1_count = 0
                renewal_t2_count = 0
                syn_sent = False
                synack_seen = False
                tcp_acked = False
                http_request = (f"{http_method} {http_path} HTTP/1.1\r\nHost: k18.test\r\n"
                                "Connection: close\r\n" +
                                ("Accept-Encoding: gzip\r\n" if http_gzip else "") + "\r\n").encode("ascii")
                get = (b"H" if http_slow_prefix else http_request
                       if http_service else b"GET / HTTP/1.0\r\n\r\n")
                client_seq = 1000
                server_seq = 0
                ack_sent = False
                http_response = bytearray()
                http_server_next = None
                http_peer_closed = False
                try:
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(f"QEMU exited before DHCP/TCP check (status {process.returncode})")
                        for key, _ in selector.select(min(0.1, max(0.0, deadline - time.monotonic()))):
                            if key.data == "serial":
                                chunk = os.read(process.stdout.fileno(), 4096)
                                if not chunk:
                                    raise RuntimeError("QEMU serial output ended before DHCP/TCP check")
                                output.extend(chunk)
                                sys.stdout.buffer.write(chunk)
                                sys.stdout.buffer.flush()
                            else:
                                packet, _ = endpoint.recvfrom(2048)
                                dhcp = parse_dhcp_frame(packet)
                                if dhcp:
                                    xid, kind = dhcp["xid"], dhcp["message_type"]
                                    lease = 12 if renewal else 60
                                    t1, t2 = (4, 8) if renewal else (None, None)
                                    if kind == 1:
                                        reply = bootp_message(2, xid, GUEST_MAC, lease, t1, t2)
                                        endpoint.sendto(udp_frame(b"\xff" * 6, SERVER_MAC, SERVER_IP,
                                                                  0xffffffff, 67, 68, reply),
                                                        ("127.0.0.1", guest_port))
                                        offered = True
                                    elif kind == 3 and offered:
                                        if not acknowledged:
                                            reply = bootp_message(5, xid, GUEST_MAC, lease, t1, t2)
                                            endpoint.sendto(udp_frame(b"\xff" * 6, SERVER_MAC, SERVER_IP,
                                                                      0xffffffff, 67, 68, reply),
                                                            ("127.0.0.1", guest_port))
                                            acknowledged = True
                                        elif renewal:
                                            phase = classify_dhcp_renewal(dhcp)
                                            if phase == "renewing" and not renewal_t2_acked:
                                                renewal_t1_seen = True
                                                renewal_t1_count += 1
                                            elif phase == "rebinding" and renewal_t1_seen:
                                                renewal_t2_seen = True
                                                renewal_t2_count += 1
                                                reply = bootp_message(5, xid, GUEST_MAC, lease, t1, t2,
                                                                      flags=dhcp["flags"])
                                                endpoint.sendto(udp_frame(b"\xff" * 6, SERVER_MAC, SERVER_IP,
                                                                          0xffffffff, 67, 68, reply),
                                                                ("127.0.0.1", guest_port))
                                                renewal_t2_acked = True
                                            elif phase == "renewing" and renewal_t2_acked:
                                                renewal_after_rebind_seen = True
                                                print(
                                                    "QEMU DHCP renewal verified: "
                                                    f"T1 unicast ({renewal_t1_count} request(s)), "
                                                    f"T2 broadcast ({renewal_t2_count} request(s)), "
                                                    "rebinding ACK accepted, next lease reached T1",
                                                    flush=True,
                                                )
                                                return
                                    continue
                                fields = tcp6_fields(packet) if ipv6_only else tcp_fields(packet)
                                if not fields:
                                    continue
                                sport, dport, seq, ack, flags, payload = fields
                                if (http_slow_prefix and sport == 80 and dport == CLIENT_PORT and
                                        flags & 0x04):
                                    print("QEMU HTTP incomplete-prefix timeout reset verified", flush=True)
                                    return
                                if sport == 80 and dport == CLIENT_PORT and flags & 0x12 == 0x12:
                                    if ack != client_seq + 1:
                                        continue
                                    server_seq = seq
                                    synack_seen = True
                                    if not ack_sent:
                                        build_tcp = tcp6_frame if ipv6_only else tcp_frame
                                        source_ip = HOST_IPV6 if ipv6_only else HOST_IP
                                        destination_ip = GUEST_IPV6 if ipv6_only else GUEST_IP
                                        endpoint.sendto(build_tcp(
                                            GUEST_MAC, HOST_MAC, source_ip, destination_ip,
                                            CLIENT_PORT, 80, client_seq + 1, server_seq + 1, 0x10),
                                            ("127.0.0.1", guest_port))
                                        endpoint.sendto(build_tcp(
                                            GUEST_MAC, HOST_MAC, source_ip, destination_ip,
                                            CLIENT_PORT, 80, client_seq + 1, server_seq + 1,
                                            0x18, get), ("127.0.0.1", guest_port))
                                        ack_sent = True
                                elif sport == 80 and dport == CLIENT_PORT and flags & 0x10:
                                    if ack == client_seq + 1 + len(get):
                                        tcp_acked = True
                                    if http_service and payload:
                                        if http_server_next is None or seq == http_server_next:
                                            http_response.extend(payload)
                                            http_server_next = (seq + len(payload)) & 0xffffffff
                                        server_ack = http_server_next if http_server_next is not None else seq
                                        endpoint.sendto(tcp_frame(
                                            GUEST_MAC, HOST_MAC, HOST_IP, GUEST_IP,
                                            CLIENT_PORT, 80, client_seq + 1 + len(get),
                                            server_ack, 0x10), ("127.0.0.1", guest_port))
                                    if http_service and flags & 0x01:
                                        fin_sequence = (seq + len(payload)) & 0xffffffff
                                        if http_server_next is None or fin_sequence == http_server_next:
                                            http_server_next = (fin_sequence + 1) & 0xffffffff
                                        http_peer_closed = True
                                        endpoint.sendto(tcp_frame(
                                            GUEST_MAC, HOST_MAC, HOST_IP, GUEST_IP,
                                            CLIENT_PORT, 80, client_seq + 1 + len(get),
                                            http_server_next, 0x10), ("127.0.0.1", guest_port))
                        ipv6_ready = b"K18 ARM IPv6 ready\r\n" in output
                        dhcp_marker = (b"K18 ARM service DHCP bound\r\n" if http_service or http_slow_prefix
                                       else b"K18 ARM DHCP bound\r\n")
                        if (not renewal and dhcp_marker in output and
                                (not ipv6_only or ipv6_ready) and not syn_sent):
                            options = b"\x02\x04\x04\xb0"
                            if ipv6_only:
                                syn = tcp6_frame(GUEST_MAC, HOST_MAC, HOST_IPV6, GUEST_IPV6,
                                                 CLIENT_PORT, 80, client_seq, 0, 0x02,
                                                 options=options)
                            else:
                                options = b"\x02\x04\x05\xb4"
                                syn = tcp_frame(GUEST_MAC, HOST_MAC, HOST_IP, GUEST_IP,
                                                CLIENT_PORT, 80, client_seq, 0, 0x02,
                                                options=options)
                            endpoint.sendto(syn, ("127.0.0.1", guest_port))
                            syn_sent = True
                        if (b"K18 ARM TCP connected\r\n" in output and tcp_acked and
                                synack_seen and acknowledged):
                            return
                        if http_service and b"\r\n\r\n" in http_response:
                            headers, body = bytes(http_response).split(b"\r\n\r\n", 1)
                            status_line = headers.split(b"\r\n", 1)[0].split()
                            status = int(status_line[1]) if len(status_line) >= 2 else 0
                            content_length = None
                            content_encoding = b""
                            for line in headers.split(b"\r\n")[1:]:
                                name, sep, value = line.partition(b":")
                                if sep and name.strip().lower() == b"content-length":
                                    content_length = int(value.strip())
                                elif sep and name.strip().lower() == b"content-encoding":
                                    content_encoding = value.strip().lower()
                            complete = (len(body) == 0 if http_method == "HEAD" else
                                        content_length is not None and len(body) >= content_length)
                            if complete and http_peer_closed:
                                if status != http_status:
                                    raise RuntimeError(f"HTTP site returned status {status}, expected {http_status}")
                                representation = body[:content_length] if content_length is not None else body
                                if http_gzip:
                                    if content_encoding != b"gzip":
                                        raise RuntimeError("HTTP site did not select the requested gzip representation")
                                    representation = gzip.decompress(representation)
                                expected_bytes = (http_expected.encode("utf-8")
                                                  if isinstance(http_expected, str)
                                                  else http_expected)
                                if expected_bytes and expected_bytes not in representation:
                                    raise RuntimeError("HTTP site response did not contain the expected marker")
                                if cpus > 1 and b"K18 ARM SMP workers ready\r\n" not in output:
                                    raise RuntimeError("HTTP fetch completed without SMP workers online")
                                print(f"QEMU HTTP {http_method} {http_path} status={status} verified ({len(body)} wire body bytes)", flush=True)
                                return
                    dhcp_bound = b"K18 ARM DHCP bound\r\n" in output
                    tcp_connected = b"K18 ARM TCP connected\r\n" in output
                    raise RuntimeError(
                        f"{'DHCP T1/T2 renewal timeout' if renewal else ('IPv6 TCP timeout' if ipv6_only else 'DHCP/TCP timeout')} "
                        f"(offer={offered}, ack={acknowledged}, dhcp_bound={dhcp_bound}, "
                        f"t1_unicast={renewal_t1_seen}, t2_broadcast={renewal_t2_seen}, "
                        f"t2_acked={renewal_t2_acked}, next_t1={renewal_after_rebind_seen}, "
                        f"syn={syn_sent}, synack={synack_seen}, tcp_ack={tcp_acked}, "
                        f"connected={tcp_connected}, http_response={len(http_response)}, "
                        f"http_peer_closed={http_peer_closed})"
                    )
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-aarch64"))
    parser.add_argument("--firmware", type=Path, default=os.environ.get(
        "AAVMF_CODE", "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd",
    ))
    parser.add_argument("--variables", type=Path, default=os.environ.get(
        "AAVMF_VARS", "/usr/share/AAVMF/AAVMF_VARS.fd",
    ))
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--cpu", default="cortex-a72")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--protocol", action="store_true", help="serve DHCP and complete an IPv4 TCP/80 exchange")
    mode.add_argument("--ipv6", action="store_true", help="serve DHCP and complete a static IPv6 TCP/80 exchange")
    mode.add_argument("--renewal", action="store_true", help="verify accelerated DHCP T1/T2 renewal and rebinding")
    mode.add_argument("--http-service", action="store_true", help="fetch the packed K18S site over HTTP/1.1")
    mode.add_argument("--http-slow-prefix", action="store_true",
                      help="verify an incomplete HTTP method prefix is reset after the service deadline")
    parser.add_argument("--http-method", choices=("GET", "HEAD"), default="GET")
    parser.add_argument("--http-path", default="/")
    parser.add_argument("--http-status", type=int, default=200)
    parser.add_argument("--http-body", help="expected substring after optional gzip decoding")
    parser.add_argument("--accept-gzip", action="store_true")
    args = parser.parse_args()
    try:
        if args.protocol or args.renewal or args.ipv6 or args.http_service or args.http_slow_prefix:
            run_protocol(args.image, args.qemu, args.firmware, args.variables, args.timeout, args.cpu,
                         renewal=args.renewal, ipv6_only=args.ipv6,
                         http_service=args.http_service,
                         cpus=4 if args.http_service or args.http_slow_prefix else 1,
                         http_method=args.http_method, http_path=args.http_path,
                         http_status=args.http_status, http_expected=args.http_body,
                         http_gzip=args.accept_gzip,
                         http_slow_prefix=args.http_slow_prefix)
        else:
            run(args.image, args.qemu, args.firmware, args.variables, args.timeout, args.cpu)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
