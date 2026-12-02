#!/usr/bin/env python3
"""Repeatedly stall TLS handshakes, then verify service slot recovery in QEMU."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path


READY = b"K18 ARM service DHCP bound"
HANDSHAKE_TIMEOUT_MS = 15_000


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("trust", type=Path)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware", type=Path,
                        default=Path("/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd"))
    parser.add_argument("--variables", type=Path,
                        default=Path("/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--server-name", default="k18.test")
    args = parser.parse_args()
    if not 1 <= args.concurrency <= 4 or args.rounds < 1 or args.timeout <= 0:
        parser.error("concurrency must be 1..4, rounds and timeout must be positive")
    for path in (args.image, args.trust, args.firmware, args.variables):
        if not path.is_file():
            parser.error(f"required file is missing: {path}")

    port = free_port()
    context = ssl.create_default_context(cafile=str(args.trust))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    with tempfile.TemporaryDirectory(prefix="k18-tls-timeout-") as temp:
        vars_copy = Path(temp) / "vars.fd"
        vars_copy.write_bytes(args.variables.read_bytes())
        command = [
            args.qemu, "-machine", "virt,acpi=off", "-cpu", "neoverse-n2", "-smp", "4",
            "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
            "-monitor", "none", "-global", "virtio-mmio.force-legacy=off",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.firmware}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
            "-drive", f"if=none,format=raw,id=disk,file={args.image},snapshot=on",
            "-device", "virtio-blk-device,drive=disk", "-device", "virtio-rng-device",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:443",
            "-device", "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
        ]
        serial = bytearray()
        serial_lock = threading.Lock()
        ready = threading.Event()
        application_ready = threading.Event()

        def read_serial(proc: subprocess.Popen[bytes]) -> None:
            assert proc.stdout
            while chunk := proc.stdout.readline():
                with serial_lock:
                    serial.extend(chunk)
                if READY in chunk:
                    ready.set()
                if b"K18 ARM TLS application" in chunk:
                    application_ready.set()
                print(chunk.decode("utf-8", "replace"), end="", flush=True)

        def stall_handshake() -> None:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                sock.settimeout(HANDSHAKE_TIMEOUT_MS / 1000 + 8)
                start = time.monotonic()
                try:
                    data = sock.recv(1)
                except (ConnectionResetError, ConnectionAbortedError):
                    data = b""
                elapsed_ms = (time.monotonic() - start) * 1000
                if data:
                    raise RuntimeError("server sent TLS data before ClientHello")
                if elapsed_ms < HANDSHAKE_TIMEOUT_MS * 0.7:
                    raise RuntimeError(f"handshake slot closed early ({elapsed_ms:.0f} ms)")

        def fetch_valid_request() -> None:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                raw.settimeout(20)
                with context.wrap_socket(raw, server_hostname=args.server_name) as tls:
                    tls.sendall((f"GET / HTTP/1.1\r\nHost: {args.server_name}\r\n"
                                 "Connection: close\r\n\r\n").encode("ascii"))
                    response = bytearray()
                    while b"\r\n\r\n" not in response:
                        block = tls.recv(4096)
                        if not block:
                            raise RuntimeError("valid recovery request closed before headers")
                        response.extend(block)
                    head, body = response.split(b"\r\n\r\n", 1)
                    if not head.startswith(b"HTTP/1.1 200 "):
                        raise RuntimeError(f"recovery returned unexpected status: {head!r}")
                    length = None
                    for line in head.split(b"\r\n")[1:]:
                        name, sep, value = line.partition(b":")
                        if sep and name.strip().lower() == b"content-length":
                            length = int(value.strip())
                            break
                    if length is None:
                        raise RuntimeError("valid recovery response omitted Content-Length")
                    while len(body) < length:
                        block = tls.recv(min(4096, length - len(body)))
                        if not block:
                            raise RuntimeError("valid recovery body ended early")
                        body += block
                    if b"K18-ARM-SERVICE-QEMU" not in body:
                        raise RuntimeError("valid recovery response marker is missing")

        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=0) as proc:
            threading.Thread(target=read_serial, args=(proc,), daemon=True).start()
            try:
                if not ready.wait(args.timeout):
                    raise RuntimeError("guest did not bind DHCP before deadline")
                for round_no in range(args.rounds):
                    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
                        list(pool.map(lambda _: stall_handshake(), range(args.concurrency)))
                    print(f"TLS handshake timeout batch {round_no + 1}/{args.rounds} passed",
                          flush=True)
                fetch_valid_request()
                if not application_ready.wait(5):
                    raise RuntimeError("guest did not log the valid post-timeout request")
                with serial_lock:
                    application_count = bytes(serial).count(b"K18 ARM TLS application")
                if application_count < 1:
                    raise RuntimeError("service did not process valid post-timeout request")
                print(f"QEMU TLS timeout recovery passed stalled={args.rounds * args.concurrency} "
                      f"valid_requests={application_count} cpus=4", flush=True)
                return 0
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
