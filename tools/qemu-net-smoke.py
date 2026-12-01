#!/usr/bin/env python3
"""Smoke-test virtio-net MMIO RX echo through QEMU's UDP socket backend."""

import argparse
import os
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import time

READY = b"K18 ARM virtio ready\r\n"
ECHOED = b"K18 ARM virtio echo queued\r\n"
MARKER = b"K18ARM-TEST-FRAME"
GUEST_MAC = bytes.fromhex("525400123456")


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_frame(destination):
    source = bytes((0x02, 0x18, 0, 0, 0, 1))
    packet = destination + source + bytes((0x88, 0xb5)) + MARKER
    return packet + bytes(max(0, 60 - len(packet)))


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
    args = parser.parse_args()
    try:
        run(args.image, args.qemu, args.firmware, args.variables, args.timeout, args.cpu)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
