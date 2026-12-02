#!/usr/bin/env python3
"""Fetch an HTTPS page from the K18 ARM QEMU guest over its UDP Ethernet link.

Example (inside the repository's WSL build environment)::

    python3 tools/qemu-tls-smoke.py build/k18-arm.img build/site-cert.pem \
        --expect "K18 test site"

The supplied PEM must contain the trusted leaf or CA certificate used to make
IDENTITY.BIN. This intentionally small client supports IPv4 and one TCP flow;
it is a release smoke check, not a general-purpose TCP implementation.
"""

from __future__ import annotations

import argparse
import brotli
import gzip
import importlib.util
import os
from pathlib import Path
import selectors
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time


_NET_PATH = Path(__file__).with_name("qemu-net-smoke.py")
_SPEC = importlib.util.spec_from_file_location("qemu_net_smoke", _NET_PATH)
_NET = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(_NET)

CLIENT_PORT = 12346
TCP_MSS = 1024
RETRANSMIT_SECONDS = 0.25


def parse_tcp4(frame: bytes):
    """Parse a bounded, unfragmented IPv4/TCP frame from QEMU."""
    if len(frame) < 54 or frame[12:14] != b"\x08\0":
        return None
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl + 20 or ip[9] != 6:
        return None
    total = struct.unpack_from("!H", ip, 2)[0]
    frag = struct.unpack_from("!H", ip, 6)[0]
    if total < ihl + 20 or total > len(ip) or frag & 0x3fff:
        return None
    tcp = ip[ihl:total]
    hlen = (tcp[12] >> 4) * 4
    if hlen < 20 or hlen > len(tcp):
        return None
    sport, dport, seq, ack = struct.unpack_from("!HHII", tcp)
    return sport, dport, seq, ack, tcp[13], tcp[hlen:]


def _tcp_packet(seq: int, ack: int, flags: int, payload: bytes = b"",
                window: int = 4096) -> bytes:
    return _NET.tcp_frame(
        _NET.GUEST_MAC, _NET.HOST_MAC, _NET.HOST_IP, _NET.GUEST_IP,
        CLIENT_PORT, 443, seq & 0xffffffff, ack & 0xffffffff, flags, payload,
        window=window,
    )


def _send(endpoint: socket.socket, guest_port: int, frame: bytes) -> None:
    endpoint.sendto(frame, ("127.0.0.1", guest_port))


def run(image: Path, trust: Path, *, qemu: str, firmware: Path,
        variables: Path, timeout: float, cpu: str, cpus: int, server_name: str,
        path: str, expected: bytes | None, method: str = "GET",
        status_expected: int = 200, accept_gzip: bool = False,
        accept_brotli: bool = False,
        slow_http_prefix: bool = False, stall_response: bool = False) -> bytes:
    if not trust.is_file():
        raise RuntimeError(f"trust certificate does not exist: {trust}")
    if not image.is_file() or not firmware.is_file() or not variables.is_file():
        raise RuntimeError("QEMU image, firmware, or variable-store file is missing")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        host_port = endpoint.getsockname()[1]
        guest_port = _NET.free_udp_port()
        endpoint.setblocking(False)
        with tempfile.TemporaryDirectory(prefix="k18-arm-tls-") as directory:
            writable_vars = Path(directory) / "vars.fd"
            shutil.copyfile(variables, writable_vars)
            command = [
                qemu, "-machine", "virt,acpi=off", "-cpu", cpu, "-smp", str(cpus), "-m", "256M",
                "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
                "-global", "virtio-mmio.force-legacy=off",
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
                "-drive", f"if=pflash,format=raw,unit=1,file={writable_vars}",
                "-drive", f"if=none,format=raw,id=disk,file={image},snapshot=on",
                "-device", "virtio-blk-device,drive=disk", "-device", "virtio-rng-device",
                "-netdev", f"socket,id=net0,udp=127.0.0.1:{host_port},localaddr=127.0.0.1:{guest_port}",
                "-device", "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
            ]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.load_verify_locations(cafile=str(trust))
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = context.wrap_bio(incoming, outgoing, server_side=False,
                                   server_hostname=server_name)
            handshake_done = False
            request_sent = False
            peer_closed = False
            response = bytearray()
            rx_next = None
            client_next = 10000
            pending: list[tuple[int, bytes, float]] = []
            unsent: list[tuple[int, bytes]] = []
            xid = None
            offered = False
            dhcp_acked = False
            dhcp_acked_at = 0.0
            syn_sent = False
            synack = False
            output = bytearray()
            deadline = time.monotonic() + timeout
            last_stall_ack = 0.0

            def queue_tcp(payload: bytes, flags: int = 0x18) -> None:
                nonlocal client_next
                for offset in range(0, len(payload), TCP_MSS):
                    segment = payload[offset:offset + TCP_MSS]
                    seq = client_next
                    client_next = (client_next + len(segment)) & 0xffffffff
                    unsent.append((seq, segment))
                send_unsent(flags)

            def send_unsent(flags: int = 0x18) -> None:
                in_flight = sum(len(data) for _, data, _ in pending)
                # The guest currently advertises a 1 KiB receive window.
                while unsent and in_flight + len(unsent[0][1]) <= 1024:
                    seq, segment = unsent.pop(0)
                    pending.append((seq, segment, time.monotonic()))
                    window = 0 if stall_response and request_sent else 4096
                    _send(endpoint, guest_port, _tcp_packet(
                        seq, rx_next or 0, flags, segment, window=window))
                    in_flight += len(segment)

            def pump_tls() -> None:
                nonlocal handshake_done, request_sent, peer_closed
                try:
                    if not handshake_done:
                        tls.do_handshake()
                        handshake_done = True
                    if handshake_done and not request_sent:
                        if slow_http_prefix:
                            request = b"H"
                        else:
                            encoding = "br" if accept_brotli else "gzip" if accept_gzip else ""
                            request = (f"{method} {path} HTTP/1.1\r\nHost: {server_name}\r\n"
                                       "Connection: close\r\n" +
                                       (f"Accept-Encoding: {encoding}\r\n" if encoding else "") + "\r\n").encode("ascii")
                        tls.write(request)
                        request_sent = True
                    while True:
                        data = tls.read(65536)
                        if not data:
                            break
                        response.extend(data)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                except ssl.SSLEOFError:
                    pass
                except ssl.SSLZeroReturnError:
                    peer_closed = True
                cipher = outgoing.read()
                if cipher:
                    queue_tcp(cipher)

            with subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process, \
                    selectors.DefaultSelector() as selector:
                assert process.stdout
                selector.register(process.stdout, selectors.EVENT_READ, "serial")
                selector.register(endpoint, selectors.EVENT_READ, "ethernet")
                try:
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(f"QEMU exited before TLS fetch (status {process.returncode})")
                        now = time.monotonic()
                        for index, (seq, data, sent_at) in enumerate(pending):
                            if now - sent_at >= RETRANSMIT_SECONDS:
                                _send(endpoint, guest_port, _tcp_packet(seq, rx_next or 0, 0x18, data))
                                pending[index] = (seq, data, now)
                        for key, _ in selector.select(0.05):
                            if key.data == "serial":
                                chunk = os.read(process.stdout.fileno(), 4096)
                                if not chunk:
                                    raise RuntimeError("QEMU serial output ended before TLS fetch")
                                output.extend(chunk)
                                sys.stdout.buffer.write(chunk)
                                sys.stdout.buffer.flush()
                                if b"K18 ARM network timeout\r\n" in output:
                                    raise RuntimeError("guest network initialization timed out")
                                continue
                            frame, _ = endpoint.recvfrom(2048)
                            dhcp = _NET.parse_dhcp_frame(frame)
                            if dhcp:
                                xid, kind = dhcp["xid"], dhcp["message_type"]
                                if kind == 1:
                                    offer = _NET.bootp_message(2, xid, _NET.GUEST_MAC)
                                    _send(endpoint, guest_port, _NET.udp_frame(
                                        b"\xff" * 6, _NET.SERVER_MAC, _NET.SERVER_IP,
                                        0xffffffff, 67, 68, offer))
                                    offered = True
                                elif kind == 3 and offered and not dhcp_acked:
                                    ack = _NET.bootp_message(5, xid, _NET.GUEST_MAC)
                                    _send(endpoint, guest_port, _NET.udp_frame(
                                        b"\xff" * 6, _NET.SERVER_MAC, _NET.SERVER_IP,
                                        0xffffffff, 67, 68, ack))
                                    dhcp_acked = True
                                    dhcp_acked_at = time.monotonic()
                                continue
                            fields = parse_tcp4(frame)
                            if not fields:
                                continue
                            sport, dport, seq, ack, flags, payload = fields
                            if sport != 443 or dport != CLIENT_PORT:
                                continue
                            if flags & 0x04:
                                if ((slow_http_prefix or stall_response) and
                                        b"K18 ARM TLS application\r\n" in output):
                                    label = "incomplete-request" if slow_http_prefix else "stalled-response"
                                    print(f"QEMU TLS {label} timeout reset verified", flush=True)
                                    return b""
                                raise RuntimeError("guest reset the TLS TCP connection")
                            if flags & 0x12 == 0x12 and not synack:
                                rx_next = (seq + 1) & 0xffffffff
                                client_next = (ack if ack else client_next)
                                synack = True
                                _send(endpoint, guest_port, _tcp_packet(client_next, rx_next, 0x10))
                                pump_tls()
                                continue
                            if ack and pending:
                                remaining = []
                                for pseq, pdata, sent_at in pending:
                                    end = (pseq + len(pdata)) & 0xffffffff
                                    # Smoke flow sizes remain far below the TCP wrap boundary.
                                    if ack < end or ack <= pseq:
                                        remaining.append((pseq, pdata, sent_at))
                                pending = remaining
                                send_unsent()
                            if payload:
                                if rx_next is None:
                                    continue
                                if seq == rx_next:
                                    rx_next = (rx_next + len(payload)) & 0xffffffff
                                    incoming.write(payload)
                                    _send(endpoint, guest_port, _tcp_packet(
                                        client_next, rx_next, 0x10,
                                        window=0 if stall_response and request_sent else 4096))
                                    pump_tls()
                                else:
                                    _send(endpoint, guest_port, _tcp_packet(
                                        client_next, rx_next, 0x10,
                                        window=0 if stall_response and request_sent else 4096))
                            if flags & 0x01 and rx_next is not None:
                                rx_next = (rx_next + 1) & 0xffffffff
                                _send(endpoint, guest_port, _tcp_packet(
                                    client_next, rx_next, 0x10,
                                    window=0 if stall_response and request_sent else 4096))
                                pump_tls()
                            if b"\r\n\r\n" in response:
                                header, body = bytes(response).split(b"\r\n\r\n", 1)
                                length = None
                                status_line = header.split(b"\r\n", 1)[0].split()
                                status = int(status_line[1]) if len(status_line) > 1 else 0
                                content_encoding = b""
                                for line in header.split(b"\r\n")[1:]:
                                    name, sep, value = line.partition(b":")
                                    if sep and name.strip().lower() == b"content-length":
                                        length = int(value.strip())
                                    elif sep and name.strip().lower() == b"content-encoding":
                                        content_encoding = value.strip().lower()
                                complete = (len(body) == 0 and peer_closed if method == "HEAD" else
                                            length is not None and len(body) >= length)
                                if complete:
                                    if status != status_expected:
                                        raise RuntimeError(f"TLS site returned status {status}, expected {status_expected}")
                                    body = body[:length] if length is not None else body
                                    if accept_gzip:
                                        if content_encoding != b"gzip":
                                            raise RuntimeError("TLS site did not select the requested gzip representation")
                                        body = gzip.decompress(body)
                                    elif accept_brotli:
                                        if content_encoding != b"br":
                                            raise RuntimeError("TLS site did not select the requested Brotli representation")
                                        body = brotli.decompress(body)
                                    result = bytes(response)
                                    if expected and expected not in body:
                                        raise RuntimeError("TLS fetch completed but expected page marker was missing")
                                    if cpus > 1 and b"K18 ARM SMP workers ready\r\n" not in output:
                                        raise RuntimeError("TLS fetch completed without SMP workers online")
                                    print(f"\nTLS 1.3 {method} {path} status={status} certificate-verified ({len(body)} body bytes)", flush=True)
                                    return result
                        # The product service loop is intentionally quiet; after
                        # its DHCP ACK reaches the guest, allow it to install the lease.
                        if (dhcp_acked and not syn_sent and
                                time.monotonic() - dhcp_acked_at >= 0.1):
                            syn = _NET.tcp_frame(
                                _NET.GUEST_MAC, _NET.HOST_MAC, _NET.HOST_IP, _NET.GUEST_IP,
                                CLIENT_PORT, 443, client_next, 0, 0x02,
                                options=b"\x02\x04\x04\xb0",
                            )
                            _send(endpoint, guest_port, syn)
                            syn_sent = True
                        now = time.monotonic()
                        if (stall_response and request_sent and rx_next is not None and
                                now - last_stall_ack >= 1.0):
                            _send(endpoint, guest_port, _tcp_packet(
                                client_next, rx_next, 0x10, window=0))
                            last_stall_ack = now
                    raise RuntimeError(
                        "TLS fetch timed out "
                        f"(dhcp={dhcp_acked},syn={syn_sent},synack={synack},"
                        f"handshake={handshake_done},request={request_sent},response={len(response)},"
                        f"peer_closed={peer_closed})"
                    )
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("trust_certificate", type=Path,
                        help="PEM trust anchor used to verify the server identity")
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-aarch64"))
    parser.add_argument("--firmware", type=Path, default=os.environ.get(
        "AAVMF_CODE", "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd"))
    parser.add_argument("--variables", type=Path, default=os.environ.get(
        "AAVMF_VARS", "/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--cpu", default="cortex-a72")
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--server-name", default="k18.test")
    parser.add_argument("--path", default="/")
    parser.add_argument("--method", choices=("GET", "HEAD"), default="GET")
    parser.add_argument("--status", type=int, default=200)
    parser.add_argument("--accept-gzip", action="store_true")
    parser.add_argument("--accept-br", action="store_true",
                        help="request and verify the precompressed Brotli representation")
    parser.add_argument("--slow-http-prefix", action="store_true",
                        help="verify an incomplete TLS HTTP request is reset after its deadline")
    parser.add_argument("--stall-response", action="store_true",
                        help="advertise a zero receive window and verify a stalled response is reset")
    parser.add_argument("--expect", help="optional byte/string that must appear in response")
    args = parser.parse_args()
    if args.accept_gzip and args.accept_br:
        parser.error("choose only one --accept-gzip or --accept-br")
    try:
        run(args.image, args.trust_certificate, qemu=args.qemu,
            firmware=args.firmware, variables=args.variables,
            timeout=args.timeout, cpu=args.cpu, cpus=args.cpus, server_name=args.server_name,
            path=args.path, expected=args.expect.encode() if args.expect else None,
            method=args.method, status_expected=args.status, accept_gzip=args.accept_gzip,
            accept_brotli=args.accept_br,
            slow_http_prefix=args.slow_http_prefix, stall_response=args.stall_response)
    except (OSError, RuntimeError, ssl.SSLError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
