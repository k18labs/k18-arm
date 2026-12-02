#!/usr/bin/env python3
"""Exercise concurrent TLS clients and TCP slot reuse against the QEMU service.

This uses QEMU user networking for multiple simultaneous host-forwarded TCP
flows. It is a stress smoke, not a protocol fuzzer.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("trust", type=Path)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware", type=Path, default=Path("/usr/share/AAVMF/AAVMF_CODE.fd"))
    parser.add_argument("--variables", type=Path, default=Path("/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--server-name", default="k18.test")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=90)
    args = parser.parse_args()
    if not args.image.is_file() or not args.trust.is_file():
        parser.error("image and trust certificate must exist")
    if not args.firmware.is_file() or not args.variables.is_file():
        parser.error("UEFI firmware and variables files must exist")
    if not 1 <= args.concurrency <= 4 or args.rounds < 1:
        parser.error("concurrency must be 1..4 and rounds must be positive")

    port = free_port()
    with tempfile.TemporaryDirectory(prefix="k18-arm-svc-stress-") as temp:
        vars_copy = Path(temp) / "vars.fd"
        vars_copy.write_bytes(args.variables.read_bytes())
        cmd = [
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
        context = ssl.create_default_context(cafile=str(args.trust))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        output = bytearray()
        output_lock = threading.Lock()
        ready = threading.Event()
        deadline = time.monotonic() + args.timeout

        def read_serial(process: subprocess.Popen[bytes]) -> None:
            assert process.stdout
            while True:
                chunk = process.stdout.readline()
                if not chunk:
                    return
                with output_lock:
                    output.extend(chunk)
                if b"K18 ARM service DHCP bound" in chunk:
                    ready.set()
                print(chunk.decode("utf-8", "replace"), end="", flush=True)

        def fetch(abort_after_headers: bool) -> None:
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            raw.settimeout(15)
            tls = context.wrap_socket(raw, server_hostname=args.server_name)
            tls.sendall((f"GET /stream.bin HTTP/1.1\r\nHost: {args.server_name}\r\n"
                         "Connection: close\r\n\r\n").encode("ascii"))
            response = bytearray()
            separator = b"\r\n\r\n"
            while separator not in response:
                chunk = tls.recv(4096)
                if not chunk:
                    raise RuntimeError("TLS connection closed before HTTP headers")
                response.extend(chunk)
            header_end = response.index(separator)
            headers = bytes(response[:header_end])
            body = bytearray(response[header_end + len(separator):])
            if not headers.startswith(b"HTTP/1.1 200 "):
                raise RuntimeError(f"unexpected response status: {headers[:80]!r}")
            content_length = None
            for line in headers.split(b"\r\n")[1:]:
                name, sep, value = line.partition(b":")
                if sep and name.strip().lower() == b"content-length":
                    content_length = int(value.strip())
                    break
            if content_length is None or content_length < 1:
                raise RuntimeError("response has no valid Content-Length")
            if abort_after_headers:
                # Reset the TCP flow while the server may still be sending the
                # body, then let later rounds verify that the slot was reused.
                tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                tls.close()
                return
            while len(body) < content_length:
                chunk = tls.recv(min(8192, content_length - len(body)))
                if not chunk:
                    raise RuntimeError(
                        f"response ended after {len(body)} of {content_length} body bytes")
                body.extend(chunk)
            tls.close()
            if len(body) != content_length or b"K18-ARM-LARGE-MARKER" not in body:
                raise RuntimeError("response body marker missing")

        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=0) as process:
            reader = threading.Thread(target=read_serial, args=(process,), daemon=True)
            reader.start()
            try:
                if not ready.wait(max(0, deadline - time.monotonic())):
                    raise RuntimeError("guest did not reach DHCP-ready state")
                # First batch forces each of the four connection slots to be
                # active together, then aborts after headers to exercise reset.
                with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
                    list(pool.map(lambda _: fetch(True), range(args.concurrency)))
                    for round_no in range(args.rounds):
                        list(pool.map(lambda _: fetch(False), range(args.concurrency)))
                        print(f"TLS concurrent round {round_no + 1}/{args.rounds} passed", flush=True)
                with output_lock:
                    serial = bytes(output)
                handled = serial.count(b"K18 ARM TLS application\r\n")
                expected = args.concurrency * (args.rounds + 1)
                if handled < expected:
                    raise RuntimeError(f"guest logged {handled} TLS requests, expected at least {expected}")
                print(f"QEMU service concurrency verified clients={args.concurrency} "
                      f"rounds={args.rounds} requests={handled} reset_reuse=passed", flush=True)
                return 0
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    raise SystemExit(main())
