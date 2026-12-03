# K18 ARM Phase 1 architecture

K18 ARM is being rebuilt as a fully assembly-written AArch64 product. The shipped EFI application and kernel are assembled from hand-written `.S` sources; Python and shell are used only for build, fixture, and test tooling. Clang is used as an assembler driver, not as a C compiler. The pinned LLVM/LLD build emits an AArch64 EFI PE/COFF application and a relocation-free AArch64 ELF64 PIE kernel.

## Boot flow

1. AAVMF starts `EFI/BOOT/BOOTAA64.EFI` on the QEMU `virt` test platform.
2. The loader opens `KERNEL.ELF` on its own boot volume, reads it within a 16 MiB bound, hashes the complete raw file with the assembly SHA-256 routine, and compares all digest bytes with the pin embedded in the EFI image.
3. The shared assembly ELF validator accepts only the restricted ELF64 little-endian AArch64 `ET_DYN` form. It rejects interpreter/TLS/dynamic relocations, invalid bounds, and writable-executable segments. The loader allocates and zeroes the validated span, copies file-backed segment bytes, and synchronizes the instruction cache.
4. Before `ExitBootServices`, the loader validates and copies the bounded FDT when present, builds boot-info v1, and prepares the private kernel and exception stacks. It obtains a fresh memory-map key and uses bounded retry rules when firmware returns `EFI_INVALID_PARAMETER`.
5. After a successful exit, the loader makes no further firmware calls. It cleans retained ranges, normalizes EL1/EL2 state, masks interrupts, and enters the kernel at EL1h. At the first instruction x0 points to boot-info, x1–x29 are zero, x30 points to the EFI return trap, and SP is aligned.
6. The kernel validates its entry state and boot-info fields, checks x30 against the retained EFI LoaderCode range and the return-trap instructions, installs the 16-slot EL1 vector table, and prints a bounded diagnostic on the test UART. Synchronous exceptions write the 48-byte terminal fault record before output and then halt.

The ABI layout and exact handoff contract are in [`boot_abi.inc`](../src/arm64/boot_abi.inc). The approved design is in [`firmware-handoff-design.md`](superpowers/specs/2026-12-03-firmware-handoff-design.md), and its execution plan is in [`2026-12-03-firmware-handoff.md`](superpowers/plans/2026-12-03-firmware-handoff.md).

## Current platform limits

Phase 1 has been validated on QEMU `virt` with AAVMF. Its temporary serial profile uses the PL011 at `0x09000000`, and its early kernel runs with translation and caches disabled. It is not physical-board support. It does not establish Secure Boot, release signing, anti-rollback, generic UEFI device discovery, W^X page mappings, or a performance claim. Phase 2 must add validated FDT-based platform discovery, memory management, page tables, proper MMIO/cache attributes, and a timer before network DMA work begins.

## Build and verification

`make` builds the normal source artifacts. `make check` runs host and QEMU checks for the EFI/kernel build, SHA-256 vectors, standalone ELF validation, normal handoff, rejection cases, stale-map retries, and terminal exceptions. See the repository [README](../README.md) for pinned tools and commands. Tests and test-only firmware variants live below `build/phase1/` and are not linked into the normal product.

## Full product roadmap

The current milestone is the firmware handoff and terminal exception base. The remaining target includes an assembly FDT parser, fixed allocator, MMU and W^X mappings, timer, FDT-discovered virtio networking, DHCP, IPv4/IPv6 TCP, cryptography, TLS 1.3, HTTP content service, and later multicore workers. The sequence and acceptance evidence are tracked in the [roadmap](roadmap.md). Passing Phase 1 does not mean these features are implemented.
