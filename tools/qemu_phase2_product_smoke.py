#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot the Phase 2 product on strict test firmware and stock AAVMF."""

import argparse
from pathlib import Path
import sys

import qemu_asm_smoke as harness

READY_MARKER = b"K18 ARM diagnostic UART ready"
PRODUCT_LEASE_MARKER = b"K18 ARM product DHCP lease pass"


def strict_boot(efi: Path, kernel: Path, qemu: str, firmware_code: Path,
                firmware_vars: Path) -> int:
    """Require serial evidence through validated MMU and clock setup."""
    harness.boot(
        efi, kernel, qemu, firmware_code, firmware_vars, 30, 30,
        expected_markers=harness.MARKERS[:3] + (READY_MARKER,),
        forbidden_markers=(PRODUCT_LEASE_MARKER,),
    )
    return 7


def run(efi: Path, kernel: Path, strict_qemu: str, strict_code: Path,
        stock_qemu: str, stock_code: Path, firmware_vars: Path) -> tuple[str, str]:
    """Require strict-profile progress and stock-AAVMF silent fail-closed behavior."""
    stage = strict_boot(efi, kernel, strict_qemu, strict_code, firmware_vars)
    if stage != 7:
        raise RuntimeError(f"strict product did not complete MMU and clock setup (stage {stage})")
    harness.boot(
        efi, kernel, stock_qemu, stock_code, firmware_vars, 30, 15,
        expected_markers=harness.MARKERS[:3],
        forbidden_markers=(READY_MARKER,),
        require_halt=True,
    )
    return ("strict profile: booted; FDT, platform, memory, MMU, and clock passed",
            "stock AAVMF: FDT_MISSING; remained silent and parked")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--efi", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--strict-qemu", required=True)
    parser.add_argument("--strict-firmware-code", type=Path, required=True)
    parser.add_argument("--stock-qemu", required=True)
    parser.add_argument("--stock-firmware-code", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    args = parser.parse_args()
    try:
        messages = run(args.efi, args.kernel, args.strict_qemu, args.strict_firmware_code,
                       args.stock_qemu, args.stock_firmware_code, args.firmware_vars)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print("\n".join(messages))


if __name__ == "__main__":
    main()
