#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Run the local K18 ARM HTTPS product against independent OpenSSL clients."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import qemu_tls_tcp_smoke as tls_harness
else:
    import qemu_tls_tcp_smoke as tls_harness


ROOT = Path(__file__).resolve().parents[1]
HTTPS_LISTENING_MARKER = b"K18 ARM HTTPS listening on port 443"
HTTPS_FAILURE_MARKER = b"K18 ARM HTTPS product failure"
SITE_BODY = b"K18 ARM packed site live test\n"
GET_REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
HEAD_REQUEST = b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n"


def _run_client(openssl: str, port: int, ca_file: Path, request: bytes, *,
                head_only: bool, timeout: float) -> bytes:
    """Keep TLS input open until the full HTTP response arrives."""
    command = tls_harness.openssl_argv(
        openssl, "127.0.0.1", port, ca_file, hostname="localhost", ignore_eof=False,
    )
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            assert process.stdin is not None and process.stdout is not None
            process.stdin.write(request)
            process.stdin.flush()
            response = bytearray()
            target = None
            deadline = time.monotonic() + timeout
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while target is None or len(response) < target:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise subprocess.TimeoutExpired(command, timeout, output=bytes(response))
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    response.extend(chunk)
                    if target is None:
                        header, separator, _ = response.partition(b"\r\n\r\n")
                        if separator:
                            lengths = [line.split(b":", 1)[1].strip()
                                       for line in header.split(b"\r\n")
                                       if line.lower().startswith(b"content-length:")]
                            if not lengths:
                                raise RuntimeError("HTTP response omitted Content-Length")
                            target = len(header) + 4 + (0 if head_only else int(lengths[0]))
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            remainder, stderr = process.communicate(timeout=max(0.1, deadline - time.monotonic()))
            response.extend(remainder)
            result = subprocess.CompletedProcess(command, process.returncode,
                                                 bytes(response), stderr)
        except BaseException:
            if process.poll() is None:
                process.kill()
                process.wait()
            raise
    stdout = result.stdout if isinstance(result.stdout, bytes) else result.stdout.encode()
    stderr = result.stderr if isinstance(result.stderr, bytes) else result.stderr.encode()
    if result.returncode:
        raise RuntimeError(f"OpenSSL product client failed ({result.returncode}): "
                           f"{stderr.decode(errors='replace')[-1500:]}")
    diagnostic = stderr.lower()
    if b"verification: ok" not in diagnostic and b"verify return code: 0 (ok)" not in diagnostic:
        raise RuntimeError("OpenSSL did not verify the product certificate chain and hostname")
    if b"protocol version: tlsv1.3" not in diagnostic:
        raise RuntimeError("product did not negotiate TLS 1.3")
    if b"unexpected eof" in diagnostic:
        raise RuntimeError("product TCP/TLS stream ended without a clean close")
    return stdout, stderr


def _verify_response(response: bytes, *, head_only: bool) -> None:
    header, separator, body = response.partition(b"\r\n\r\n")
    if not separator or not header.startswith(b"HTTP/1.1 200 OK\r\n"):
        raise RuntimeError(f"unexpected HTTP response: {response[:500]!r}")
    lengths = [line.split(b":", 1)[1].strip() for line in header.split(b"\r\n")
               if line.lower().startswith(b"content-length:")]
    if len(lengths) != 1:
        raise RuntimeError("packed-site response must contain exactly one Content-Length")
    try:
        content_length = int(lengths[0])
    except ValueError as error:
        raise RuntimeError("packed-site response has an invalid Content-Length") from error
    if content_length != len(SITE_BODY):
        raise RuntimeError("packed-site response has the wrong Content-Length")
    if head_only:
        if body:
            raise RuntimeError("HEAD response included a body")
    elif body != SITE_BODY:
        raise RuntimeError(f"GET response did not return the packed site: {body[:200]!r}")


@contextmanager
def product_fixture(openssl, *, ipv4_only=False, recovery_test=False):
    """Build a private HTTPS fixture image and yield its inputs."""
    # Namespace-isolated QEMU tests run as an unprivileged mapped UID. On a
    # Windows-mounted WSL workspace, copytree's permission preservation is not
    # supported inside that namespace, so allow those tests to stage private
    # fixtures on a Linux filesystem without moving the source checkout.
    scratch_root = os.environ.get("K18_TEST_SCRATCH_ROOT")
    build_root = (Path(scratch_root) if scratch_root else
                  ROOT / "build" / "phase2" / "https-live-smoke")
    build_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="https-inputs-", dir=build_root) as input_temp:
        input_root = Path(input_temp)
        site = input_root / "site"
        site.mkdir()
        (site / "index.html").write_bytes(SITE_BODY)
        identity = input_root / "identity"
        identity.mkdir()
        chain = identity / "localhost.pem"
        key = identity / "localhost.key"
        ca_file = identity / "ca.pem"
        ca_key = identity / "ca.key"
        csr = identity / "localhost.csr"
        extensions = identity / "localhost.ext"
        generated = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-noenc", "-sha256", "-days", "1",
             "-subj", "/CN=K18 ARM HTTPS test CA", "-addext",
             "basicConstraints=critical,CA:TRUE", "-addext",
             "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(ca_key), "-out", str(ca_file)],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        if generated.returncode:
            raise RuntimeError(f"OpenSSL test CA generation failed: {generated.stderr[-1000:]}")
        generated = subprocess.run(
            [openssl, "req", "-new", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-noenc", "-sha256",
             "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(csr)],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        if generated.returncode:
            raise RuntimeError(f"OpenSSL localhost key generation failed: {generated.stderr[-1000:]}")
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid,issuer\n",
            encoding="ascii", newline="\n",
        )
        generated = subprocess.run(
            [openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca_file),
             "-CAkey", str(ca_key), "-CAcreateserial", "-days", "1", "-sha256",
             "-extfile", str(extensions), "-out", str(chain)],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        if generated.returncode:
            raise RuntimeError(f"OpenSSL test leaf signing failed: {generated.stderr[-1000:]}")
        # Run the unmodified product policy and builder in a disposable source
        # tree. Their fixed build paths stay private to this fixture.
        private = input_root / "source"
        shutil.copytree(ROOT / "src/arm64", private / "src/arm64")
        tools = private / "tools"
        tools.mkdir()
        for script in (ROOT / "tools").glob("*.py"):
            shutil.copyfile(script, tools / script.name)
        result = subprocess.run(
            [sys.executable, str(tools / "build_arm_https_product.py"),
             "--site", str(site), "--chain", str(chain), "--key", str(key),
             "--ca-file", str(ca_file), "--hostname", "localhost", "--openssl", openssl,
             *(("--ipv4-only",) if ipv4_only else ())],
            cwd=private, capture_output=True, text=True, timeout=180,
        )
        if result.returncode:
            raise RuntimeError(f"private HTTPS product build failed: {result.stderr[-2000:]}")
        output = private / "build/phase2/https-local/image"
        if recovery_test:
            # The ordinary build has already applied product policy. Derive a
            # separate test manifest and build it outside the release image path.
            root = private / "build/phase2/https-local"
            manifest = json.loads((root / "https-product.json").read_text(encoding="utf-8"))
            manifest["defines"].append("K18_NET_RECOVERY_TEST=1")
            fixture_manifest = root / "network-recovery-test.json"
            fixture_manifest.write_text(json.dumps(manifest), encoding="utf-8")
            output = root / "network-recovery-test"
            result = subprocess.run(
                [sys.executable, str(tools / "build_phase2_variant.py"),
                 "--manifest", str(fixture_manifest), "--out", str(output)],
                cwd=private, capture_output=True, text=True, timeout=180,
            )
            if result.returncode:
                raise RuntimeError(f"private recovery fixture build failed: {result.stderr[-2000:]}")
        keep_images = os.environ.get("K18_TEST_KEEP_IMAGES")
        if keep_images and not recovery_test:
            kept = Path(keep_images)
            kept.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(output / "KERNEL.ELF", kept / "KERNEL.ELF")
        for secret in (key, ca_key, csr, extensions, identity / "ca.srl"):
            secret.unlink(missing_ok=True)
        yield output / "BOOTAA64.EFI", output / "KERNEL.ELF", ca_file, input_root


def run(strict_qemu, firmware_code, firmware_vars, *, openssl="openssl", cpu="neoverse-n2",
        startup_timeout=60, client_timeout=30, ipv4_only=False):
    """Build a private fixture image, then validate GET, HEAD, and connection reuse."""
    with product_fixture(openssl, ipv4_only=ipv4_only) as (efi, kernel, ca_file, input_root):
        port = tls_harness.reserve_host_port()
        with tempfile.TemporaryDirectory(prefix="qemu-https-", dir=input_root) as qemu_work:
            with tls_harness.qemu_session(
                Path(qemu_work), efi, kernel, strict_qemu, firmware_code, firmware_vars,
                host_port=port, server_port=443, cpu=cpu, startup_timeout=startup_timeout,
                listening_marker=HTTPS_LISTENING_MARKER,
                failure_markers=tls_harness.TLS_FAILURE_MARKERS + (HTTPS_FAILURE_MARKER,),
            ) as qemu:
                for request, head_only in ((GET_REQUEST, False), (HEAD_REQUEST, True)):
                    try:
                        response, diagnostic = _run_client(
                            openssl, port, ca_file, request, head_only=head_only,
                            timeout=client_timeout,
                        )
                    except subprocess.TimeoutExpired as error:
                        serial = tls_harness.read_available_serial(qemu.stdout)
                        raise RuntimeError(
                            f"product OpenSSL client timed out; stdout={error.stdout!r}; "
                            f"stderr={error.stderr!r}; QEMU serial={serial!r}"
                        ) from error
                    try:
                        _verify_response(response, head_only=head_only)
                    except RuntimeError as error:
                        serial = tls_harness.read_available_serial(qemu.stdout)
                        raise RuntimeError(
                            f"{error}; OpenSSL stderr={diagnostic.decode(errors='replace')[-1500:]!r}; "
                            f"QEMU serial={serial!r}"
                        ) from error
    return "strict QEMU HTTPS TLS 1.3 GET/HEAD and sequential connection reuse passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-qemu", default=str(ROOT / "tools/qemu-profile/qemu-virt-no-acpi"))
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--cpu", choices=("max", "cortex-a72", "cortex-a57",
                                          "neoverse-n2", "neoverse-v1"), default="neoverse-n2")
    parser.add_argument("--startup-timeout", type=tls_harness.positive_timeout, default=60)
    parser.add_argument("--client-timeout", type=tls_harness.positive_timeout, default=30)
    parser.add_argument("--ipv4-only", action="store_true",
                        help="build and exercise the IPv4-only fallback profile")
    args = parser.parse_args()
    try:
        result = run(args.strict_qemu, args.strict_firmware_code, args.firmware_vars,
                     openssl=args.openssl, cpu=args.cpu,
                     startup_timeout=args.startup_timeout, client_timeout=args.client_timeout,
                     ipv4_only=args.ipv4_only)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(result)


if __name__ == "__main__":
    main()
