# AArch64 product sources

The normal product is assembled from `sha256.S`, `elf_validate.S`, and `uefi_handoff.S` into the AArch64 EFI application, plus `kernel_entry.S`, `exception_vectors.S`, and `pl011_diag.S` into `KERNEL.ELF`. `kernel.ld` defines a relocation-free, read-only executable ELF image. `boot_abi.inc` is the shared boot-info and terminal-record layout.

`kernel_fault_test.S`, SHA known-answer wrappers, ELF fixture wrappers, loader trace variants, and FDT test variants are test-only. `make test-artifacts` writes them under `build/phase1/`; they are not inputs to the normal EFI or kernel links.

Build from the repository root with the pinned LLVM 21.1.8 toolchain. `make` produces the normal EFI and kernel artifacts. `make check-assembly-only kernel-elf-check` verifies link provenance and ELF constraints. `make check` runs the host suite and QEMU/AAVMF acceptance matrix. See the root [README](../../README.md) and [architecture](../../docs/architecture.md) for supported behavior and platform limits.
