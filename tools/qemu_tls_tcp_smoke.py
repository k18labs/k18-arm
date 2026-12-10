# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Run the isolated K18 ARM TLS server against an independent OpenSSL client."""

from contextlib import contextmanager
import argparse
import math
import os
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import time

if __package__:
    from .qemu_asm_smoke import MARKERS as BOOT_MARKERS
    from .tls_test_identity import temporary_test_identity
else:
    from qemu_asm_smoke import MARKERS as BOOT_MARKERS
    from tls_test_identity import temporary_test_identity


ROOT = Path(__file__).resolve().parents[1]
LEASE_MARKER = b"K18 ARM product DHCP lease pass"
READY_MARKER = b"K18 ARM diagnostic UART ready"
LISTENING_MARKER = b"K18 ARM TLS test listening"
RNG_FAILURE_MARKER = b"K18 ARM TLS test RNG init failed"
TLS_FAILURE_MARKERS = (RNG_FAILURE_MARKER, b"K18 ARM terminal fault")
BOOT_LIMIT = 64 * 1024
HTTP_REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n"
    b"Content-Type: text/plain\r\n\r\nK18 ARM OK!\n"
)


def positive_timeout(value):
    """Return a finite positive timeout, accepting numeric CLI strings."""
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("timeout must be finite and positive")
    return seconds


def qemu_argv(qemu, firmware_code, firmware_vars, disk, *, host_port, cpu="neoverse-n2",
              server_port=18443, smp_cpus=1):
    """Build the strict AArch64 QEMU command with one loopback TCP forward."""
    if not 1 <= int(host_port) <= 65535:
        raise ValueError("host port must be in 1..65535")
    if not 1 <= int(server_port) <= 65535:
        raise ValueError("server port must be in 1..65535")
    if not cpu or any(char.isspace() for char in cpu):
        raise ValueError("invalid QEMU CPU profile")
    if type(smp_cpus) is not int or not 1 <= smp_cpus <= 8:
        raise ValueError("SMP CPU count must be an integer from 1 through 8")
    qemu_path = lambda path: str(Path(path).resolve()).replace(",", ",,")
    return [
        str(qemu), "-machine", "virt-10.2,acpi=off", "-accel", "tcg", "-cpu", cpu,
        "-smp", str(smp_cpus),
        "-m", "256M", "-nodefaults", "-display", "none", "-serial", "stdio",
        "-monitor", "none", "-semihosting-config", "enable=on,target=native",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={qemu_path(firmware_code)}",
        "-drive", f"if=pflash,format=raw,unit=1,file={qemu_path(firmware_vars)}",
        "-drive", f"if=none,format=raw,id=boot,readonly=on,file=fat:{qemu_path(disk)}",
        "-device", "virtio-blk-device,drive=boot",
        "-global", "virtio-mmio.force-legacy=false",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{int(host_port)}-:{int(server_port)}",
        "-device", "virtio-net-device,netdev=net0,bus=virtio-mmio-bus.0",
    ]


def openssl_argv(openssl, host, port, cafile, *, hostname="localhost", ignore_eof=True):
    """Build a strict TLS 1.3 OpenSSL client command for the test service."""
    if not 1 <= int(port) <= 65535:
        raise ValueError("client port must be in 1..65535")
    return [
        str(openssl), "s_client", "-connect", f"{host}:{int(port)}", "-servername", hostname,
        "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-groups", "X25519",
        "-sigalgs", "ecdsa_secp256r1_sha256", "-CAfile", str(cafile), "-verify", "1",
        "-verify_return_error", "-verify_hostname", hostname, "-state", "-brief",
        *( ["-ign_eof"] if ignore_eof else [] ),
    ]


def verify_client_result(result):
    """Require the exact HTTP bytes, chain/hostname verification, and TLS close_notify."""
    stdout = result.stdout if isinstance(result.stdout, bytes) else result.stdout.encode()
    stderr = result.stderr if isinstance(result.stderr, bytes) else result.stderr.encode()
    if result.returncode != 0:
        raise RuntimeError(f"OpenSSL client failed ({result.returncode}): {stderr.decode(errors='replace')}")
    if stdout != HTTP_RESPONSE:
        raise RuntimeError("OpenSSL client received an unexpected HTTP response")
    diagnostic = stderr.lower()
    if b"verification: ok" not in diagnostic and b"verify return code: 0 (ok)" not in diagnostic:
        raise RuntimeError("OpenSSL did not report successful certificate verification")
    if b"protocol version: tlsv1.3" not in diagnostic:
        raise RuntimeError("OpenSSL did not negotiate TLS 1.3")
    if b"alert read:" not in diagnostic or (
        b"close_notify" not in diagnostic and b"close notify" not in diagnostic
    ):
        raise RuntimeError("OpenSSL did not observe the peer close_notify")
    if b"unexpected eof" in diagnostic:
        raise RuntimeError("TLS stream ended without a clean close_notify")
    return stdout


def wait_for_boot_markers(process, expected, *, timeout, forbidden=()):
    """Read serial output until each expected marker appears in order."""
    output = bytearray()
    pending = b""
    seen = 0
    deadline = time.monotonic() + positive_timeout(timeout)

    def fail(reason):
        captured = bytes(output).decode("utf-8", errors="replace")
        missing = ", ".join(marker.decode(errors="replace") for marker in expected[seen:])
        suffix = f"; missing markers: {missing}" if missing else ""
        if captured:
            suffix += f"\nQEMU serial output:\n{captured}"
        raise RuntimeError(reason + suffix)

    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while seen < len(expected):
            if process.poll() is not None:
                fail(f"QEMU exited ({process.returncode}) before boot markers")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                fail("QEMU timed out before expected serial markers")
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                fail("QEMU serial output closed before expected markers")
            output.extend(chunk)
            if len(output) > BOOT_LIMIT:
                fail("QEMU exceeded the bounded boot-output limit")
            *lines, pending = (pending + chunk).split(b"\n")
            for raw in lines:
                line = raw.removesuffix(b"\r")
                if any(line == marker for marker in forbidden):
                    fail(f"QEMU emitted forbidden marker: {line.decode(errors='replace')}")
                if line in expected:
                    if seen >= len(expected) or line != expected[seen]:
                        fail(f"QEMU emitted an out-of-order marker: {line.decode(errors='replace')}")
                    seen += 1
    return bytes(output)


def read_available_serial(stream):
    """Drain only already-ready QEMU serial bytes for useful failure diagnostics."""
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while selector.select(0):
            chunk = os.read(stream.fileno(), 4096)
            if not chunk:
                break
            output.extend(chunk)
            if len(output) >= BOOT_LIMIT:
                break
    return bytes(output)


@contextmanager
def qemu_session(working_directory, efi, kernel, strict_qemu, firmware_code, firmware_vars,
                 *, host_port, cpu="neoverse-n2", startup_timeout=45, server_port=18443,
                 listening_marker=LISTENING_MARKER, failure_markers=TLS_FAILURE_MARKERS):
    """Copy a private EFI disk, boot QEMU, and always stop the child process."""
    working_directory = Path(working_directory)
    working_directory.mkdir(parents=True, exist_ok=True)
    disk = working_directory / "disk"
    boot_directory = disk / "EFI" / "BOOT"
    boot_directory.mkdir(parents=True)
    shutil.copyfile(efi, boot_directory / "BOOTAA64.EFI")
    shutil.copyfile(kernel, disk / "KERNEL.ELF")
    writable_vars = working_directory / "vars.fd"
    shutil.copyfile(firmware_vars, writable_vars)
    command = qemu_argv(strict_qemu, firmware_code, writable_vars, disk,
                        host_port=host_port, cpu=cpu, server_port=server_port)
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as process:
        try:
            expected = tuple(BOOT_MARKERS[:3]) + (READY_MARKER, LEASE_MARKER, listening_marker)
            try:
                wait_for_boot_markers(process, expected, timeout=startup_timeout,
                                      forbidden=failure_markers)
            except RuntimeError as error:
                raise RuntimeError(f"{error}\nQEMU command: {command!r}") from error
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def run_openssl_client(openssl, port, cafile, *, timeout=15, request=HTTP_REQUEST,
                       hostname="localhost", ignore_eof=True):
    """Run OpenSSL with one bounded request and return its completed process result."""
    return subprocess.run(openssl_argv(openssl, "127.0.0.1", port, cafile,
                                       hostname=hostname, ignore_eof=ignore_eof),
                          input=request, capture_output=True, timeout=positive_timeout(timeout))


def reserve_host_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build_test_image(identity, output_directory, *, python=sys.executable):
    command = [python, str(ROOT / "tools/build_phase2_variant.py"),
               "--manifest", str(identity.manifest), "--out", str(output_directory)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"TLS test image build failed: {result.stderr.strip()}\n{result.stdout.strip()}")
    return Path(output_directory) / "BOOTAA64.EFI", Path(output_directory) / "KERNEL.ELF"


def run(strict_qemu, firmware_code, firmware_vars, *, openssl="openssl", cpu="neoverse-n2",
        startup_timeout=45, client_timeout=15):
    """Build a disposable TLS image and verify it over a strict live QEMU boot."""
    build_root = ROOT / "build/phase2"
    build_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="tls13-tcp-live-", dir=build_root) as temporary:
        work = Path(temporary)
        with temporary_test_identity(parent=work) as identity:
            efi, kernel = build_test_image(identity, work / "image")
            port = reserve_host_port()
            with qemu_session(work / "qemu", efi, kernel, strict_qemu, firmware_code,
                              firmware_vars, host_port=port, cpu=cpu,
                              startup_timeout=startup_timeout) as qemu:
                try:
                    result = run_openssl_client(openssl, port, identity.certificate,
                                                timeout=client_timeout)
                except subprocess.TimeoutExpired as error:
                    serial = read_available_serial(qemu.stdout)
                    raise RuntimeError(
                        f"OpenSSL client timed out after {client_timeout}s; "
                        f"client stdout={error.stdout!r}; client stderr={error.stderr!r}; "
                        f"QEMU serial={serial!r}"
                    ) from error
                return verify_client_result(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-qemu", default=str(ROOT / "tools/qemu-profile/qemu-virt-no-acpi"))
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cpu", choices=("max", "cortex-a72", "cortex-a57",
                                          "neoverse-n2", "neoverse-v1"), default="neoverse-n2")
    parser.add_argument("--startup-timeout", type=positive_timeout, default=45)
    parser.add_argument("--client-timeout", type=positive_timeout, default=15)
    args = parser.parse_args()
    try:
        response = run(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                       openssl=args.openssl, startup_timeout=args.startup_timeout,
                       client_timeout=args.client_timeout, cpu=args.cpu)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        parser.exit(1, f"{error}\n")
    sys.stdout.buffer.write(response)
    print("strict QEMU/OpenSSL TLS 1.3 interop passed", file=sys.stderr)


if __name__ == "__main__":
    main()
