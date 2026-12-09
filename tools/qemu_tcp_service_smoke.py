#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the strict-QEMU TCP echo integration check against a test-only K18 image.

The kernel used here must emit the TCP-ready marker only after DHCP has bound
and the test-only echo service is accepting connections. Keep the echo handler
out of the product manifest.
"""

import argparse
import math
from pathlib import Path
import queue
import shutil
import socket
import subprocess
import tempfile
import threading
import time


BOOT_MARKERS = (
    b"K18 ARM UEFI entry",
    b"K18 ARM kernel SHA-256 pin verified",
    b"K18 ARM kernel ELF loaded",
    b"K18 ARM diagnostic UART ready",
    b"K18 ARM product DHCP lease pass",
    b"K18 ARM test TCP echo ready",
)
FAILURE_MARKERS = (
    b"K18 ARM product DHCP init failed",
    b"K18 ARM product DHCP runtime failed",
    b"K18 ARM test TCP echo failed at init",
    b"K18 ARM test TCP echo failed at service step",
    b"K18 ARM test TCP echo failed",
    b"K18 ARM terminal fault",
)
DEBUG_MARKERS = (
    b"K18 ARM test TCP echo RX payload received",
    b"K18 ARM test TCP echo SEND busy",
    b"K18 ARM test TCP echo SEND queued",
    b"K18 ARM test TCP echo SEND accepted",
    b"K18 ARM test TCP echo SEND failed",
    b"K18 ARM test TCP echo RX marker write returned ok",
    b"K18 ARM test TCP echo RX marker write returned nonzero",
    b"K18 ARM test TCP echo NEXT step entered",
    b"K18 ARM test TCP echo NEXT step returned ok",
    b"K18 ARM test TCP echo UART marker write failed",
)
OUTPUT_LIMIT = 64 * 1024
TEST_PAYLOADS = (b"k18 tcp echo\x00first", b"second connection works")


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("expected finite positive seconds")
    return seconds


def reserve_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _collect_output(process, events, stop):
    total = 0
    pending = b""
    seen = 0
    while not stop.is_set():
        chunk = process.stdout.read(4096)
        if not chunk:
            events.put(("exit", process.poll(), pending))
            return
        total += len(chunk)
        if total > OUTPUT_LIMIT:
            events.put(("error", f"QEMU exceeded the {OUTPUT_LIMIT}-byte serial limit"))
            return
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            line = line.removesuffix(b"\r")
            if line in FAILURE_MARKERS or line.startswith(b"K18 ARM test TCP echo failed at"):
                events.put(("error", "QEMU emitted failure marker: " + line.decode()))
                return
            if line in DEBUG_MARKERS:
                events.put(("debug", line))
            if line in BOOT_MARKERS:
                if seen >= len(BOOT_MARKERS) or line != BOOT_MARKERS[seen]:
                    events.put(("error", "QEMU marker out of order: " + line.decode()))
                    return
                seen += 1
                events.put(("marker", seen, line))


def _wait_ready(process, events, timeout):
    deadline = time.monotonic() + timeout
    seen = 0
    captured = []
    while seen < len(BOOT_MARKERS):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            detail = "\n".join(captured)
            missing = ", ".join(item.decode() for item in BOOT_MARKERS[seen:])
            raise RuntimeError(f"timed out waiting for QEMU marker(s): {missing}\n{detail}")
        try:
            item = events.get(timeout=min(remaining, 0.2))
        except queue.Empty:
            if process.poll() is not None:
                raise RuntimeError(f"QEMU exited ({process.returncode}) before TCP service was ready")
            continue
        if item[0] == "error":
            raise RuntimeError(item[1])
        if item[0] == "exit":
            raise RuntimeError(f"QEMU exited ({item[1]}) before TCP service was ready")
        _, seen, marker = item
        captured.append(marker.decode())


def _connect_retry(port, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1)
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            return sock
        except OSError as error:
            last_error = error
            time.sleep(0.05)
    raise RuntimeError(f"could not connect to forwarded guest TCP service: {last_error}")


def _read_exact(sock, length):
    result = bytearray()
    while len(result) < length:
        data = sock.recv(length - len(result))
        if not data:
            raise RuntimeError("guest closed the TCP stream before echoing the full payload")
        result.extend(data)
    return bytes(result)


def _read_until_eof(sock):
    while True:
        data = sock.recv(4096)
        if not data:
            return
        raise RuntimeError(f"unexpected bytes after echo: {data!r}")


def _exercise_echo(port, timeout, events):
    try:
        for payload in TEST_PAYLOADS:
            with _connect_retry(port, timeout) as sock:
                sock.sendall(payload)
                received = _read_exact(sock, len(payload))
                if received != payload:
                    raise RuntimeError(f"TCP echo mismatch: sent {payload!r}, received {received!r}")
                sock.shutdown(socket.SHUT_WR)
                _read_until_eof(sock)
    except (OSError, RuntimeError) as error:
        diagnostics = []
        while True:
            try:
                item = events.get_nowait()
            except queue.Empty:
                break
            if item[0] == "debug":
                diagnostics.append(item[1].decode())
        suffix = ""
        if diagnostics:
            suffix = "; serial diagnostics: " + ", ".join(diagnostics)
        raise RuntimeError(f"{error}{suffix}") from error


def run(efi, kernel, strict_qemu, firmware_code, firmware_vars,
        startup_timeout=30, service_timeout=20, guest_port=18080, pcap_output=None):
    if not 1 <= guest_port <= 65535:
        raise ValueError("guest TCP port must be between 1 and 65535")
    host_port = reserve_loopback_port()
    with tempfile.TemporaryDirectory(prefix="k18-tcp-smoke-") as directory:
        root = Path(directory)
        disk = root / "disk"
        boot_dir = disk / "EFI" / "BOOT"
        boot_dir.mkdir(parents=True)
        shutil.copyfile(efi, boot_dir / "BOOTAA64.EFI")
        shutil.copyfile(kernel, disk / "KERNEL.ELF")
        vars_file = root / "vars.fd"
        shutil.copyfile(firmware_vars, vars_file)
        pcap_path = None
        if pcap_output is not None:
            pcap_path = Path(pcap_output).resolve()
            pcap_path.parent.mkdir(parents=True, exist_ok=True)
        qemu_path = lambda path: str(path.resolve()).replace(",", ",,")
        command = [
            strict_qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "256M",
            "-nodefaults", "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={qemu_path(firmware_code)}",
            "-drive", f"if=pflash,format=raw,unit=1,file={qemu_path(vars_file)}",
            "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{qemu_path(disk)}",
            "-device", "virtio-blk-device,drive=boot",
            "-global", "virtio-mmio.force-legacy=false",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:{guest_port}",
        ]
        if pcap_path is not None:
            command.extend(["-object", f"filter-dump,id=k18tcpdump,netdev=net0,file={qemu_path(pcap_path)}"])
        command.extend(["-device", "virtio-net-device,netdev=net0,bus=virtio-mmio-bus.0"])
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, bufsize=0) as process:
            events = queue.Queue()
            stop = threading.Event()
            reader = threading.Thread(target=_collect_output, args=(process, events, stop), daemon=True)
            reader.start()
            try:
                _wait_ready(process, events, startup_timeout)
                _exercise_echo(host_port, service_timeout, events)
                return b"TCP echo passed on two sequential connections"
            finally:
                stop.set()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                reader.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--strict-qemu", required=True)
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--startup-timeout", type=positive_seconds, default=30)
    parser.add_argument("--service-timeout", type=positive_seconds, default=20)
    parser.add_argument("--guest-port", type=int, default=18080)
    parser.add_argument("--pcap", type=Path,
                        help="write the QEMU network capture here and retain it after the run")
    args = parser.parse_args()
    try:
        run(args.efi, args.kernel, args.strict_qemu, args.strict_firmware_code,
            args.firmware_vars, args.startup_timeout, args.service_timeout, args.guest_port,
            args.pcap)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print("strict QEMU: TCP echo passed on two sequential guest connections")


if __name__ == "__main__":
    main()
