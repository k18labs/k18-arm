# SPDX-License-Identifier: Apache-2.0
"""Create a short-lived localhost identity and manifest for the TLS test image."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

if __package__:
    from . import embed_tls_identity as embed
else:
    import embed_tls_identity as embed


ROOT = embed.REPO_ROOT
MANIFEST = ROOT / "tools/phase2-build/tls13-tcp-test.json"


@dataclass(frozen=True)
class TLSTestIdentity:
    certificate: Path
    manifest: Path


@contextmanager
def temporary_test_identity(parent=ROOT / "build/phase2", *, openssl="openssl"):
    """Yield the trust anchor and build manifest until the caller exits the context."""
    parent = Path(parent).resolve()
    if embed.IGNORED_BUILD_ROOT.is_symlink() or not parent.is_relative_to(embed.IGNORED_BUILD_ROOT):
        raise ValueError("TLS test identity must be generated under ignored build/")
    parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="tls13-tcp-identity-", dir=parent) as temporary:
        directory = Path(temporary)
        certificate = directory / "localhost.pem"
        key = directory / "localhost.key"
        identity_include = directory / "identity.inc"
        manifest = directory / MANIFEST.name

        result = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-noenc", "-sha256", "-days", "1",
             "-subj", "/CN=K18 TLS-over-TCP test", "-addext", "subjectAltName=DNS:localhost",
             "-addext", "basicConstraints=critical,CA:FALSE", "-addext",
             "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth",
             "-keyout", str(key), "-out", str(certificate)],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode:
            raise RuntimeError(f"OpenSSL test identity generation failed: {result.stderr.strip()}")
        embed.write_secret_atomic(identity_include, embed.build_include(certificate, key))
        key.unlink()

        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        data["include_paths"].append(directory.relative_to(ROOT).as_posix())
        manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        yield TLSTestIdentity(certificate, manifest)
