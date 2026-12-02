#!/usr/bin/env python3
"""Run selected upstream tlsfuzzer TLS 1.3 probes against the QEMU service."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


TLSFUZZER_URL = "https://github.com/tlsfuzzer/tlsfuzzer.git"
TLSFUZZER_COMMIT = "51aad6e9ae42f5b045fa9b76129fe0746631784d"
READY_MARKER = b"K18 ARM service DHCP bound"
FAILED_MARKER = b"K18 ARM service startup failed"


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def checkout_tlsfuzzer(destination: Path) -> Path:
    subprocess.run(["git", "clone", "--filter=blob:none", "--no-checkout",
                    TLSFUZZER_URL, str(destination)], check=True)
    subprocess.run(["git", "-C", str(destination), "checkout", "--quiet",
                    TLSFUZZER_COMMIT], check=True)
    actual = subprocess.check_output(
        ["git", "-C", str(destination), "rev-parse", "HEAD"], text=True).strip()
    if actual != TLSFUZZER_COMMIT:
        raise RuntimeError(f"tlsfuzzer checkout mismatch: {actual}")
    return destination


def set_tls13_compatible_record_default(source: Path) -> None:
    # Upstream tlsfuzzer's Connect defaults to SSL 3.0 record version 0x0300.
    # K18 accepts TLS 1.3 ClientHello records at 0x0301 or 0x0303, so adapt
    # only that default while keeping all upstream conversation logic intact.
    messages = source / "tlsfuzzer" / "messages.py"
    text = messages.read_text(encoding="utf-8")
    old = "def __init__(self, hostname, port, version=(3, 0), timeout=5):"
    new = "def __init__(self, hostname, port, version=(3, 1), timeout=5):"
    if old in text:
        if text.count(old) != 1:
            raise RuntimeError("unexpected tlsfuzzer Connect declaration count")
        messages.write_text(text.replace(old, new, 1), encoding="utf-8")
    elif new not in text:
        raise RuntimeError("pinned tlsfuzzer Connect declaration changed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware", type=Path,
                        default=Path("/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd"))
    parser.add_argument("--variables", type=Path,
                        default=Path("/usr/share/AAVMF/AAVMF_VARS.fd"))
    parser.add_argument("--cpu", default="neoverse-n2")
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--tlsfuzzer-source", type=Path,
                        help="use an existing checkout, which must match the pinned commit")
    args = parser.parse_args()

    for path in (args.image, args.firmware, args.variables):
        if not path.is_file():
            parser.error(f"required file is missing: {path}")
    if args.cpus < 1 or args.timeout <= 0:
        parser.error("--cpus and --timeout must be positive")

    temp = tempfile.TemporaryDirectory(prefix="k18-tlsfuzzer-")
    temp_root = Path(temp.name)
    variables = temp_root / "vars.fd"
    shutil.copyfile(args.variables, variables)
    if args.tlsfuzzer_source:
        source = args.tlsfuzzer_source.resolve()
        actual = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        if actual != TLSFUZZER_COMMIT:
            parser.error(f"tlsfuzzer source must be {TLSFUZZER_COMMIT}, got {actual}")
    else:
        source = checkout_tlsfuzzer(temp_root / "tlsfuzzer")
    set_tls13_compatible_record_default(source)

    port = free_tcp_port()
    command = [
        args.qemu, "-machine", "virt,acpi=off", "-cpu", args.cpu, "-smp", str(args.cpus),
        "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
        "-monitor", "none", "-global", "virtio-mmio.force-legacy=off",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.firmware}",
        "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
        "-drive", f"if=none,format=raw,id=disk,file={args.image},snapshot=on",
        "-device", "virtio-blk-device,drive=disk", "-device", "virtio-rng-device",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:443",
        "-device", "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
    ]
    output = bytearray()
    ready = threading.Event()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, bufsize=0) as process:
        assert process.stdout

        def copy_serial() -> None:
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    return
                output.extend(chunk)
                try:
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                except BrokenPipeError:
                    pass
                if READY_MARKER in output:
                    ready.set()

        reader = threading.Thread(target=copy_serial, daemon=True)
        reader.start()
        deadline = time.monotonic() + args.timeout
        try:
            while time.monotonic() < deadline and not ready.is_set():
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited before DHCP bind (status {process.returncode})")
                if FAILED_MARKER in output:
                    raise RuntimeError("K18 ARM service reported startup failure")
                ready.wait(0.1)
            if not ready.is_set():
                raise RuntimeError("QEMU service did not bind DHCP before timeout")

            probes = [
                ("test-tls13-conversation.py", "sanity", "-g", "x25519"),
                ("test-tls13-version-negotiation.py", "tls 1.8 only"),
                ("test-tls13-invalid-ciphers.py", "only invalid cipher 0x1306"),
            ]
            for script, probe, *extra in probes:
                if process.poll() is not None:
                    raise RuntimeError(f"QEMU exited during tlsfuzzer probes (status {process.returncode})")
                print(f"Running pinned tlsfuzzer probe: {script} / {probe}", flush=True)
                subprocess.run([sys.executable, str(source / "scripts" / script),
                                "-h", "127.0.0.1", "-p", str(port), *extra, probe],
                               cwd=source, check=True, timeout=args.timeout)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        if not ready.is_set():
            raise RuntimeError("QEMU serial output ended before service became ready")
    temp.cleanup()


if __name__ == "__main__":
    main()
