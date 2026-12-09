#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare local-only inputs for a K18 ARM HTTPS product build.

This command validates a TLS server identity with OpenSSL, checks that its
private key matches the leaf certificate, and packs a static site. It writes
only below ignored build/phase2/https-local by default. The generated assembly
include contains the private key and must never be committed or published.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

if __package__:
    from . import arm_https_manifest, arm_site_pack, embed_tls_identity
else:
    import arm_https_manifest
    import arm_site_pack
    import embed_tls_identity


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = REPO_ROOT / "build" / "phase2" / "https-local"
MAX_CA_BYTES = 4 << 20
HOST_RE = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\Z")


class BuildInputsError(ValueError):
    """Invalid or unsafe local HTTPS build input."""


def _read_bounded(path: Path, limit: int, label: str) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise BuildInputsError(f"{label} is empty or exceeds its size limit")
    return data


def _safe_out(path: Path) -> Path:
    if path.is_symlink():
        raise BuildInputsError("output directory must not be a symlink")
    lexical = path if path.is_absolute() else (Path.cwd() / path)
    lexical = Path(os.path.abspath(lexical))
    root_lexical = REPO_ROOT / "build" / "phase2"
    root = root_lexical.resolve(strict=False)
    try:
        relative = lexical.relative_to(root_lexical)
    except ValueError as error:
        raise BuildInputsError("output must be below ignored build/phase2/") from error
    if (REPO_ROOT / "build").is_symlink() or (REPO_ROOT / "build" / "phase2").is_symlink():
        raise BuildInputsError("build output parents must not be symlinks")
    cursor = root_lexical
    for component in relative.parts:
        cursor = cursor / component
        if cursor.is_symlink():
            raise BuildInputsError("output path components must not be symlinks")
    resolved = lexical.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise BuildInputsError("resolved output must remain below ignored build/phase2/") from error
    return resolved


def _extension_text(certificate_text: str, title: str) -> str:
    lines = certificate_text.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith(title + ":"):
            continue
        base_indent = len(line) - len(line.lstrip())
        body = []
        for candidate in lines[index + 1:]:
            if not candidate.strip():
                continue
            indent = len(candidate) - len(candidate.lstrip())
            if indent <= base_indent:
                break
            body.append(candidate.strip())
        return " ".join(body)
    return ""


def validate_identity_with_openssl(
    chain_path: Path, key_path: Path, ca_file: Path, hostname: str,
    openssl: str = "openssl",
) -> None:
    """Require trusted, current, SSL-server-valid certificate and DNS SAN match."""
    if not HOST_RE.fullmatch(hostname) or ".." in hostname:
        raise BuildInputsError("hostname must be a plain DNS name without a URL or wildcard")
    chain_bytes = _read_bounded(chain_path, embed_tls_identity.MAX_PEM_BYTES, "certificate chain")
    _read_bounded(key_path, embed_tls_identity.MAX_PEM_BYTES, "private key")
    _read_bounded(ca_file, MAX_CA_BYTES, "CA bundle")
    certificates = embed_tls_identity._pem_certificates(chain_bytes)
    # OpenSSL performs path building, signature, validity-time, key-usage,
    # EKU and hostname checks. Its exit status is the only trusted result.
    try:
        executable = shutil.which(openssl) if os.path.basename(openssl) == openssl else openssl
        if not executable:
            raise BuildInputsError("OpenSSL was not found; install it or pass --openssl")
        with tempfile.TemporaryDirectory(prefix="k18-arm-identity-") as directory:
            temp = Path(directory)
            leaf = temp / "leaf.pem"
            intermediates = temp / "intermediates.pem"
            leaf.write_bytes(b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(certificates[0]) + b"\n-----END CERTIFICATE-----\n")
            if len(certificates) > 1:
                intermediates.write_bytes(b"".join(
                    b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(cert) + b"\n-----END CERTIFICATE-----\n"
                    for cert in certificates[1:]
                ))
            details = subprocess.run(
                [executable, "x509", "-in", str(leaf), "-noout", "-text"],
                capture_output=True, text=True, check=False, timeout=30,
            )
            if details.returncode != 0:
                raise BuildInputsError("OpenSSL could not inspect the leaf certificate")
            certificate_text = details.stdout
            san = _extension_text(certificate_text, "X509v3 Subject Alternative Name")
            eku = _extension_text(certificate_text, "X509v3 Extended Key Usage")
            key_usage = _extension_text(certificate_text, "X509v3 Key Usage")
            if "DNS:" not in san:
                raise BuildInputsError("leaf certificate must include a DNS Subject Alternative Name")
            if "TLS Web Server Authentication" not in eku:
                raise BuildInputsError("leaf certificate must include the TLS server authentication EKU")
            if "Digital Signature" not in key_usage:
                raise BuildInputsError("leaf certificate must allow digital signatures")
            command = [executable, "verify", "-purpose", "sslserver", "-verify_hostname", hostname,
                       "-CAfile", str(ca_file)]
            if len(certificates) > 1:
                command += ["-untrusted", str(intermediates)]
            command.append(str(leaf))
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        raise BuildInputsError(f"OpenSSL identity validation failed to run: {type(error).__name__}") from error
    if result.returncode != 0:
        # Do not echo command arguments or input contents into build logs.
        reason = result.stderr.strip().splitlines()[-1:] or result.stdout.strip().splitlines()[-1:]
        detail = reason[0][:240] if reason else "certificate verification rejected the identity"
        raise BuildInputsError(f"OpenSSL rejected the HTTPS identity: {detail}")


def prepare(site: Path, chain: Path, key: Path, ca_file: Path, hostname: str,
            out: Path, openssl: str = "openssl") -> Path:
    output = _safe_out(out)
    generated_paths = (output / "identity.inc", output / "site" / "site.bin",
                       output / "site" / "site.inc", output / "site" / "site.json")
    input_paths = (chain, key, ca_file)
    for generated in generated_paths:
        if any(generated.resolve(strict=False) == item.resolve(strict=False) for item in input_paths):
            raise BuildInputsError("an output path must not replace an identity or CA input")
    validate_identity_with_openssl(chain, key, ca_file, hostname, openssl)
    identity = embed_tls_identity.build_include(chain, key)
    output.mkdir(parents=True, exist_ok=True)
    site_out = output / "site"
    arm_https_manifest.migrate_stale_site_blob_source(output)
    arm_site_pack.pack_site(site, site_out)
    embed_tls_identity.write_secret_atomic(output / "identity.inc", identity)
    certificate = _read_bounded(chain, embed_tls_identity.MAX_PEM_BYTES, "certificate chain")
    site_meta = json.loads((site_out / "site.json").read_text(encoding="utf-8"))
    metadata = {
        "hostname": hostname,
        "certificate_chain_sha256": hashlib.sha256(certificate).hexdigest(),
        "site_sha256": hashlib.sha256((site_out / "site.bin").read_bytes()).hexdigest(),
        "site_bytes": site_meta["bytes"],
        "identity_include": "identity.inc (contains private key material)",
        "source_license": "Apache-2.0",
    }
    temp_meta = output / ".https-inputs.json.tmp"
    temp_meta.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(temp_meta, output / "https-inputs.json")
    return output


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", required=True, type=Path, help="static site directory")
    parser.add_argument("--chain", required=True, type=Path, help="PEM leaf certificate followed by intermediates")
    parser.add_argument("--key", required=True, type=Path, help="unencrypted P-256 private-key PEM")
    parser.add_argument("--ca-file", required=True, type=Path, help="trusted CA bundle used for release validation")
    parser.add_argument("--hostname", required=True, help="DNS name clients will use")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="ignored build output directory")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable")
    args = parser.parse_args(argv)
    try:
        output = prepare(args.site, args.chain, args.key, args.ca_file, args.hostname, args.out, args.openssl)
    except (OSError, ValueError, arm_site_pack.PackError, embed_tls_identity.IdentityError) as error:
        parser.error(str(error))
    print(f"prepared local HTTPS inputs at {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
