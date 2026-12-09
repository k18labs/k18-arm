#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a local K18 ARM HTTPS product image from private local inputs.

The generated identity include contains private key material and the packed
site can contain private content. All generated files stay below ignored
build/phase2/https-local; never publish that directory.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

if __package__:
    from . import arm_https_manifest, build_arm_https_inputs, build_phase2_variant
else:
    import arm_https_manifest
    import build_arm_https_inputs
    import build_phase2_variant


ROOT = arm_https_manifest.ROOT
OUT = arm_https_manifest.OUT
MANIFEST = arm_https_manifest.MANIFEST
IMAGE = OUT / "image"


class ProductBuildError(ValueError):
    """Invalid local build setup or missing required product source."""


def product_manifest(*, ipv6: bool = True) -> dict[str, object]:
    arm_https_manifest.write_site_blob_source()
    return arm_https_manifest.manifest_spec(ipv6=ipv6)


def write_manifest(path: Path = MANIFEST, *, ipv6: bool = True) -> Path:
    """Write the fixed source manifest at its required product-policy path."""
    lexical = arm_https_manifest._require_no_symlink_components(path)
    expected = Path(os.path.abspath(MANIFEST))
    if lexical != expected:
        raise ProductBuildError("HTTPS product manifest must use the ignored build/phase2 path")
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(product_manifest(ipv6=ipv6), indent=2) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(prefix=".https-product-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(encoded)
        os.replace(temporary_name, path)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
    return path


def build(site: Path, chain: Path, key: Path, ca_file: Path, hostname: str,
          openssl: str = "openssl", *, ipv6: bool = True) -> Path:
    # Input preparation validates the local identity, packs the site, and
    # keeps generated material in the ignored output tree.
    build_arm_https_inputs.prepare(site, chain, key, ca_file, hostname, OUT, openssl)
    manifest = write_manifest(ipv6=ipv6)
    build_phase2_variant.build(manifest, IMAGE, product_policy=True, https_ipv6=ipv6)
    return IMAGE


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", required=True, type=Path)
    parser.add_argument("--chain", required=True, type=Path)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--ca-file", required=True, type=Path)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--openssl", default="openssl")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("--ipv4-only", action="store_false", dest="ipv6",
                        help="build only the IPv4 service instead of the default dual-stack service")
    family.add_argument("--ipv6", action="store_true", dest="ipv6", help=argparse.SUPPRESS)
    parser.set_defaults(ipv6=True)
    args = parser.parse_args(argv)
    try:
        output = build(args.site, args.chain, args.key, args.ca_file, args.hostname, args.openssl,
                       ipv6=args.ipv6)
    except (OSError, ValueError, build_arm_https_inputs.BuildInputsError,
            build_arm_https_inputs.arm_site_pack.PackError,
            build_arm_https_inputs.embed_tls_identity.IdentityError,
            build_phase2_variant.BuildError) as error:
        parser.error(str(error))
    print(f"built local HTTPS product at {output}")
    print("The image, generated manifest, identity include, and site data are private local build outputs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
