# K18 ARM Assembly-First Restart

## Intent

Restart K18 ARM as an AArch64 assembly project whose shipped UEFI application and
kernel contain no C implementation. The goal is to make low-level control and
hand-written ARM64 implementation central to the project. This is a source project;
GitHub releases do not attach EFI or disk-image binaries.

The public `k18labs/k18-arm` repository was reset in place to the assembly-first restart
on 2026-12-03. Continue work by committing to that same repository. The verified local
Git bundle and source archive remain recovery references; do not delete or recreate the
public repository or rewrite its history again as part of this restart.

## Goals

- Write the EFI loader, kernel entry, exception handling, memory management, device-tree
  parser, timer, virtio-MMIO driver, network stack, crypto, TLS, HTTP service, and SMP
  paths in hand-written AArch64 assembly.
- Keep the current externally visible K18 feature set as the final target: UEFI boot,
  virtio-net MMIO, DHCP, IPv4/IPv6 TCP, TLS 1.3, static HTTP content, artifact
  authentication, and multicore TLS workers.
- Rebuild incrementally from a minimal, bootable assembly base. Each milestone is
  runnable and tested before another subsystem is added.
- Keep build, packaging, test orchestration, test clients, and reference-vector handling
  in Python or shell where useful. No C implementation may be linked into the shipped
  EFI application or kernel.
- Keep the old implementation only as a local behavior reference during migration; do
  not copy its C runtime into the restarted repository.
- Preserve Apache-2.0 licensing and source-only GitHub releases.

## Non-goals

- Do not force the system payload under the old 18,000-byte reference. Full features
  take priority, as already chosen for K18 ARM.
- Do not claim that assembly alone guarantees better speed, smaller images, or stronger
  security. Measure generated image size and benchmark on real AArch64 hardware when
  available.
- Do not treat QEMU results as physical-board or Secure Boot validation.
- Do not remove networking, TLS, IPv6, or SMP to make the first milestones easier; they
  may be introduced later in the sequence below.

## Approaches considered

1. **Assembly-first restart (chosen):** create a fresh assembly-only runtime and grow it
   from boot to the full feature set in verified milestones. This produces a coherent
   assembly design and avoids carrying C runtime interfaces forward, at the cost of the
   longest time to feature parity.
2. **Module-by-module C-to-assembly parity port:** translate each current C module while
   keeping its current interfaces and behavior. This may reach parity sooner, but risks
   reproducing C-shaped interfaces and implementation structure in assembly.
3. **Small assembly fast path with C for the rest:** smallest immediate rewrite, but it
   does not meet the requested assembly-first direction.

## Runtime and build shape

- Use `.S` source organized by subsystem, with shared `.inc` macros only for repeated
  instruction patterns and structure offsets. Keep entry and exception vectors separate
  from UEFI and protocol code.
- Build the EFI application for AArch64 PE/COFF and the kernel as freestanding AArch64
  ELF using LLVM/Clang's integrated assembler and LLD. The compiler is an assembler and
  linker driver only; generated C or compiler-emitted C runtime code is prohibited.
- Document the UEFI AArch64 calling convention at firmware boundaries and the internal
  kernel register/stack ABI. Specify register clobbers, stack alignment, structure
  layouts, and CPU feature checks in headers or assembly include files.
- Keep host-side build, image creation, QEMU control, TLS clients, fuzz orchestration,
  and vector parsing in Python/shell. Host test code is not linked into the product.
- Start single-core with UART diagnostics, bounded boot information, a fixed allocator,
  W^X page mappings, and exception reporting. Then add timer, FDT, virtio MMIO, and
  virtio-net. Add IPv4/TCP and DHCP first, then IPv6, followed by crypto/TLS/HTTP. Add
  SMP after the single-core queues and ownership rules pass their tests.
- Preserve the old `SITE.BIN` and `IDENTITY.BIN` input concepts unless the assembly
  design finds an explicit size or format issue. Keep Brotli/gzip preprocessing on the
  host; the kernel serves precompressed bytes.
- Preserve current fail-closed entropy requirements, bounded packet parsing, W^X,
  artifact hash pinning, TLS secret wiping, handshake/request/response deadlines, and
  recovery tests.

## Verification and completion criteria

- Every milestone boots on QEMU `virt`/AAVMF and has a narrow test target before work
  advances to the next milestone.
- Build inspection confirms that product EFI and kernel artifacts are built only from
  assembly objects and contain no C object or compiler-generated runtime dependency.
- Tests cover boot handoff, W^X, malformed FDT/ELF/network inputs, queue boundaries,
  crypto vectors, TLS parsing and timeouts, site responses, tamper rejection, and SMP
  queue ownership as each feature is introduced.
- The final QEMU suite exercises the same source-level behavior expected from the
  current public preview. CI builds from a clean checkout using documented pinned
  dependencies.
- Report size and performance measurements honestly. QEMU establishes functional
  behavior, not physical speed or hardware compatibility.
- Keep the verified recovery bundle as a local recovery reference while implementation
  continues in the existing repository. Do not rewrite public history again as part of
  this restart. Create a release tag only when the implementation has a documented
  release-ready feature milestone.

## Decisions still left to the builder

- Exact AArch64 assembly macro conventions, register allocation, and internal ABI,
  subject to the documented firmware ABI and reviewable clobber rules.
- The exact size of each implementation milestone and which QEMU tests best exercise it.
- Whether any current on-disk format needs adjustment; keep existing formats by default.
