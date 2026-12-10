# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Canonical source manifest for the local K18 ARM HTTPS product build."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build" / "phase2" / "https-local"
MANIFEST = OUT / "https-product.json"
MAX_PRODUCT_SITE_BYTES = 24 << 20  # Leave 8 MiB of the 32 MiB kernel cap for code/data.

EFI_SOURCES = [
    "src/arm64/sha256.S",
    "src/arm64/elf_validate.S",
    "src/arm64/uefi_handoff.S",
]
KERNEL_SOURCES = [
    "src/arm64/kernel_entry.S",
    "src/arm64/exception_vectors.S",
    "src/arm64/pl011_diag.S",
    "src/arm64/fdt_validate.S",
    "src/arm64/platform_discover.S",
    "src/arm64/memory_init.S",
    "src/arm64/smp_state.S",
    "src/arm64/smp.S",
    "src/arm64/page_alloc.S",
    "src/arm64/mmu_tables.S",
    "src/arm64/mmu_enable.S",
    "src/arm64/clock.S",
    "src/arm64/dma.S",
    "src/arm64/virtio_mmio.S",
    "src/arm64/virtio_mmio_hw.S",
    "src/arm64/net_runtime.S",
    "src/arm64/net_l2.S",
    "src/arm64/net_ip.S",
    "src/arm64/net_udp.S",
    "src/arm64/net_dhcp.S",
    "src/arm64/net_dhcp_client.S",
    "src/arm64/net_tcp.S",
    "src/arm64/net_tcp_conn.S",
    "src/arm64/net_tcp_frame.S",
    "src/arm64/net_service.S",
    "src/arm64/net_client.S",
    "src/arm64/net_service_worker.S",
    "src/arm64/net_https_worker.S",
    "src/arm64/net_smp_bridge.S",
    "src/arm64/net_smp_egress.S",
    "src/arm64/net_smp_route.S",
    "src/arm64/smp_queue.S",
    "src/arm64/smp_dispatch.S",
    "src/arm64/smp_worker.S",
    "src/arm64/smp_worker_sched.S",
    "src/arm64/net_smp_product.S",
    "src/arm64/sha256.S",
    "src/arm64/hmac_hkdf.S",
    "src/arm64/aes_gcm.S",
    "src/arm64/rng.S",
    "src/arm64/p256.S",
    "src/arm64/ecdsa_der.S",
    "src/arm64/x25519.S",
    "src/arm64/tls13_parse.S",
    "src/arm64/tls13_record.S",
    "src/arm64/tls13_stream.S",
    "src/arm64/tls13_hkdf_label.S",
    "src/arm64/tls13_schedule.S",
    "src/arm64/tls13_transcript.S",
    "src/arm64/tls13_server.S",
    "src/arm64/tls13_record_aead.S",
    "src/arm64/tls13_finished.S",
    "src/arm64/tls13_application_keys.S",
    "src/arm64/tls13_flight.S",
    "src/arm64/tls13_connection.S",
    "src/arm64/net_http.S",
    "src/arm64/net_https_app.S",
    "build/phase2/https-local/site_blob.S",
]
DEFINES = ["K18_PHASE2=1", "K18_PRODUCT=1", "K18_HTTPS_PRODUCT=1", "K18_SMP_STARTUP=1",
           "K18_SMP_RNG_STARTUP=1", "K18_SMP_WORKER_ASSIGNMENT=1",
           "K18_SMP_PRODUCT_CANDIDATE=1", "K18_SMP_PRODUCT_ROUTE_CANDIDATE=1",
           "K18_SMP_CLIENT_TIMER_POLL=1", "K18_DISPATCH_CLIENT_LEASES=1"]
if os.environ.get("K18_LIFECYCLE_DIAG") == "1":
    DEFINES.append("K18_LIFECYCLE_DIAG=1")
IPV6_SOURCES = [
    "src/arm64/net_icmp6.S",
    "src/arm64/net_tcp_frame6.S",
    "src/arm64/net_ipv6_control.S",
]
INCLUDE_PATHS = [
    "build/phase2/https-local",
    "build/phase2/https-local/site",
    "src/arm64",
]


class HttpsManifestError(ValueError):
    """The fixed HTTPS product source set is not available."""


def _require_no_symlink_components(path: Path) -> Path:
    lexical = Path(os.path.abspath(path))
    try:
        relative = lexical.relative_to(ROOT)
    except ValueError as error:
        raise HttpsManifestError("HTTPS generated paths must remain inside the repository") from error
    cursor = ROOT
    for component in relative.parts:
        cursor = cursor / component
        if cursor.is_symlink():
            raise HttpsManifestError("HTTPS generated path components must not be symlinks")
    return lexical


def validate_product_site_size(size: int) -> None:
    """Keep the embedded site below the kernel loader's 32 MiB image cap."""
    if size < 1 or size > MAX_PRODUCT_SITE_BYTES:
        raise HttpsManifestError(
            f"packed site must be 1..{MAX_PRODUCT_SITE_BYTES >> 20} MiB; "
            "the EFI loader caps the complete kernel image at 32 MiB"
        )


def manifest_spec(require_inputs: bool = True, *, ipv6: bool = True) -> dict[str, object]:
    _require_no_symlink_components(OUT)
    generated_source = "build/phase2/https-local/site_blob.S"
    sources = [*KERNEL_SOURCES, *(IPV6_SOURCES if ipv6 else ())]
    required_sources = tuple(item for item in sources if item != generated_source)
    required = (*EFI_SOURCES, *required_sources, "src/arm64/kernel.ld")
    if require_inputs:
        _require_no_symlink_components(OUT / "identity.inc")
        _require_no_symlink_components(OUT / "site" / "site.bin")
        _require_no_symlink_components(OUT / "site" / "site.inc")
        _require_no_symlink_components(OUT / "site_blob.S")
        required = (*required, generated_source)
    missing = [item for item in required if not (ROOT / item).is_file()]
    if missing:
        raise HttpsManifestError("HTTPS product sources are incomplete: " + ", ".join(missing))
    if require_inputs and (not (OUT / "identity.inc").is_file()
                           or not (OUT / "site" / "site.inc").is_file()):
        raise HttpsManifestError("local identity and site inputs are not prepared")
    if require_inputs:
        validate_product_site_size((OUT / "site" / "site.bin").stat().st_size)
    return {
        "modification_notice": "Modified by K18 ARM contributors in 2026.",
        "kind": "efi-kernel",
        "efi_sources": EFI_SOURCES,
        "kernel_sources": sources,
        "efi_entry": "efi_main",
        "kernel_entry": "kernel_entry",
        "defines": [*DEFINES, *(("K18_IPV6_SERVICE=1",) if ipv6 else ())],
        "include_paths": INCLUDE_PATHS,
        "kernel_linker_script": "src/arm64/kernel.ld",
    }


LEGACY_SITE_BLOB_SOURCE = (
    "// SPDX-License-Identifier: Apache-2.0\n"
    "// Generated by tools/arm_https_manifest.py; embeds local site data.\n"
    '#include "site.inc"\n'
    '.section .rodata.k18_https_site,"a",%progbits\n'
    ".balign 16\n"
    ".global k18_https_site_blob\n"
    ".type k18_https_site_blob,%object\n"
    "k18_https_site_blob:\n"
    '.incbin "site.bin"\n'
    ".size k18_https_site_blob, .-k18_https_site_blob\n"
)


def migrate_stale_site_blob_source(output: Path = OUT) -> None:
    """Remove only the exact old generated source that polluted the packer dir."""
    stale = output / "site" / "site_blob.S"
    _require_no_symlink_components(stale)
    if not stale.exists():
        return
    if stale.is_symlink() or not stale.is_file():
        raise HttpsManifestError("stale site output is not a regular generated source")
    try:
        content = stale.read_text(encoding="ascii")
    except (OSError, UnicodeError) as error:
        raise HttpsManifestError("cannot safely inspect stale generated site source") from error
    if content != LEGACY_SITE_BLOB_SOURCE:
        raise HttpsManifestError("site output contains an unrecognized file; refusing to remove it")
    stale.unlink()


def write_site_blob_source() -> Path:
    """Emit fixed assembly beside the packer-owned site directory."""
    _require_no_symlink_components(OUT / "site_blob.S")
    site_dir = OUT / "site"
    blob = site_dir / "site.bin"
    constants = site_dir / "site.inc"
    if not blob.is_file() or blob.is_symlink() or not constants.is_file() or constants.is_symlink():
        raise HttpsManifestError("packed site inputs are missing or unsafe")
    source = OUT / "site_blob.S"
    if source.is_symlink():
        raise HttpsManifestError("generated site assembly source must not be a symlink")
    text = (
        "// SPDX-License-Identifier: Apache-2.0\n"
        "// Generated by tools/arm_https_manifest.py; embeds local site data.\n"
        '#include "site/site.inc"\n'
        '.section .rodata.k18_https_site,"a",%progbits\n'
        ".balign 16\n"
        ".global k18_https_site_blob\n"
        ".type k18_https_site_blob,%object\n"
        "k18_https_site_blob:\n"
        '.incbin "site/site.bin"\n'
        ".size k18_https_site_blob, .-k18_https_site_blob\n"
    )
    descriptor, temporary_name = tempfile.mkstemp(prefix=".site_blob-", suffix=".tmp", dir=OUT)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary_name, source)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
    return source
