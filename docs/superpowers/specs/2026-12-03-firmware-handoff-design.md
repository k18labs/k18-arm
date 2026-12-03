# Phase 1: Firmware Handoff and Exception Vectors

## Goal and scope

Extend the assembly-only UEFI smoke seed into the first independently entered
freestanding AArch64 ELF kernel. The EFI application loads and validates `KERNEL.ELF`,
obtains a bounded UEFI memory map, makes a bounded `ExitBootServices()` attempt with
stale-key recovery, and transfers control using a documented handoff record. The kernel
normalizes EL2 to EL1 when needed, installs an EL1 vector table, emits an early diagnostic
on the QEMU `virt` PL011, and records then halts on a terminal exception.

This milestone establishes the handoff contract on QEMU `virt`. The full K18 ARM effort
continues after Phase 1 with FDT parsing, memory/MMU policy, timer and hardware discovery,
then the remaining roadmap phases. All shipped executable code remains hand-written
AArch64 assembly. Python and shell can build ELF/FAT images and test QEMU output.

## Existing state and reference handling

The current active tree builds an AArch64 PE/COFF EFI application from
`src/arm64/uefi_smoke.S` and `kernel_smoke.S`; its kernel stub is still called under
firmware and returns. The roadmap names firmware handoff and exceptions as the next
subsystem. The preserved older source tree has a C loader that reads files through
Simple File System, validates/copies ELF segments, returns a memory map and FDT in
`boot_info`, and passes a seed. Its `src/arm64/entry.S` attempts EL2-to-EL1 setup and
installs a 2 KiB-aligned 16-slot vector table. Those are useful behavior clues only: the
assembly implementation must independently validate table offsets, status handling,
EL-level state, ELF restrictions, and exception-stack safety. Do not copy the C runtime,
its ABI, or unverified assumptions.

The top-level restart design now records that the repository reset was completed in
place on 2026-12-03. This Phase 1 plan performs no Git history or remote operation and
continues in the existing repository.

## Alternatives and calls

| Choice | Alternatives | Call and tradeoff |
| --- | --- | --- |
| ELF loading | Ask UEFI `LoadImage()` to load a PE/COFF child; use a fixed-address ELF; load ELF segments manually | Manually validate/copy a restricted static AArch64 ELF. `LoadImage()` does not define ELF loading. A relocatable PIE avoids a fixed RAM address but needs strict relocation policy. |
| ELF relocations | Arbitrary dynamic linker; implement common relocations; reject relocations | Reject `PT_INTERP`, `PT_TLS`, and all dynamic relocations in Phase 1. Require PC-relative assembly and a link check proving no relocation records. This keeps the loader small and auditable; it limits kernel assembly/linker constructs until a later design explicitly adds relocations. |
| Kernel image | Reuse packed K18Z from the old C product; place raw ELF on the test FAT volume | Use raw `KERNEL.ELF` for this first QEMU milestone. K18Z is a separate packaging concern and its old format is not copied into this loader. |
| Memory-map sizing | Fixed capacity, unbounded allocation, or bounded growth | Start at 64 KiB and grow to `max(required + 64 KiB, 2 * capacity)` only on `EFI_BUFFER_TOO_SMALL`, with a 1 MiB cap and at most five growth operations. Allocate every other handoff buffer before the final map read. |
| Stale map key | Retry every error; retry indefinitely; halt after one invalid key | Retry only `EFI_INVALID_PARAMETER`, at most four stale-key retries (five total `ExitBootServices()` calls). After the first exit call, do not use console/filesystem/protocol services; only reacquire the map, use memory-allocation services if capacity growth is required, and retry. Any other status or exhausted bound enters a local masked WFE halt; never return to firmware after an exit attempt. |
| Kernel privilege level | Assume EL1; remain at firmware's current level; normalize EL2 to EL1 | Loader accepts only EL1/EL2 and uses the current-level `ELR_ELx`/`SPSR_ELx` plus `ERET` to enter the ELF at EL1h. EL1 input resets to EL1h; EL2 input returns to EL1h. This gives the kernel one first-instruction state. |
| Early translation/cache mode | Assume EL1 mappings are inherited; build full page tables now; use temporary MMU-off QEMU stage | Clean the exact handoff code/data ranges to PoC, disable active EL translation/caches, and clear `HCR_EL2.VM` on the EL2 path before `ERET`. This avoids relying on undefined lower-EL tables. MMU-off is QEMU-only; Phase 2 adds real mappings and attributes. |
| Early console | Depend on UEFI console after exit; wait for FDT-driven UART discovery; fixed board UART | Use the QEMU `virt` PL011 at `0x09000000` only in this milestone and declare that profile in `boot_info`. Output is bounded polled MMIO. This is not portable board discovery; Phase 2 must replace the profile constant with validated FDT-derived device data before claiming hardware support. |
| Exception policy | Return from all exceptions; recover BRK; print from a C handler | Every Phase 1 vector is terminal. Mask DAIF, switch to an allocated emergency stack before memory writes, snapshot a fixed record, attempt bounded PL011 output, then WFE forever. No C handler, allocator, firmware call, or return from the exception. |

## UEFI application and ELF contract

The exported EFI entry stays `efi_main(image_handle, system_table)` under the AArch64
UEFI/AAPCS64 ABI: `x0` is image handle, `x1` is system table, `sp` is 16-byte aligned,
and callee-saved registers used by the loader are restored on a normal EFI error return.
On successful handoff it never returns. Validate required table/protocol/function
pointers before dereference and validate EFI statuses after each call.

Open `KERNEL.ELF` from the EFI image's own boot volume using Loaded Image,
HandleProtocol, and Simple File System. Use bounded metadata storage and require a
non-empty file no larger than 16 MiB. Read exactly the reported file size; reject short
reads, unexpected extra data, directory entries, invalid sizes, and arithmetic overflow.
Before parsing or executing it, hash the exact complete file with the hand-written
assembly SHA-256 routine and constant-time compare the 32-byte digest to the build-time
pin embedded in the EFI image. The host build creates the pin include only after
`KERNEL.ELF` is finalized. A mismatch fails before `ExitBootServices` and before any
kernel entry. This creates an integrity link only when the EFI application itself is
trusted (for example, by a verified Secure Boot chain); it does not authenticate an
EFI image that an attacker can replace. No `SITE.BIN` or `IDENTITY.BIN` is loaded in
this milestone.

`k18_elf_validate(x0=file_base, x1=file_bytes, x2=layout_out) -> x0=status` is a pure,
hand-written assembly validator with no firmware calls, allocation, or input writes. It
returns zero on valid input and nonzero on rejection; on success it fills a 40-byte
layout record: offset 0 load-min-vaddr u64, 8 load-span u64, 16 entry-offset u64, 24
program-header-table file pointer u64, 32 phnum u32, 36 reserved-zero u32. The EFI loader
and a standalone assembly-only EFI test application link this same `.S` routine.
QEMU boots the test application directly through firmware with fixtures embedded as
data, independently of the external ELF loader. Match the Task 0 host checker's ELF
rules and compare successful layouts, including the program-header pointer expressed as
a file offset. Task 0's host parser tests remain the separate reference suite.

Accept only ELF64, little-endian, current-version, `EM_AARCH64`, `ET_DYN` images with a
64-byte ELF header and a bounded program-header table (offset at least 64 bytes,
1–32 entries, 56 bytes per entry). Require a 4-byte-aligned AArch64 entry with
`p_vaddr <= e_entry < p_vaddr + p_filesz` in an executable `PT_LOAD`.
Load segments into one contiguous `EFI_LOADER_CODE`
allocation no larger than 32 MiB. Require `p_filesz <= p_memsz`, ranges inside the
file/image span, overflow-safe arithmetic, and no load segment with both PF_W and PF_X.
For each load, require `p_vaddr` aligned to 4 KiB and `p_offset` congruent to
`p_vaddr` modulo `p_align`, a power of two from 1 through 4096. Compare nonempty load
ranges with their exclusive ends rounded up to 4 KiB to check overlap and determine the
span. Zero each `p_memsz - p_filesz` tail. Clean instruction/data cache after copying
before branching.

Outside `PT_LOAD` and `PT_DYNAMIC`, ignore only `PT_NULL`, `PT_NOTE`, `PT_PHDR`,
`PT_GNU_EH_FRAME`, `PT_GNU_RELRO`, `PT_GNU_PROPERTY`, and `PT_GNU_STACK` without PF_X.
Reject all other program-header types, including `PT_INTERP`, `PT_TLS`, and
`PT_SHLIB`. Require each `PT_DYNAMIC` file range to fit in the file and in its declared
memory size, contain whole 16-byte entries, and terminate with `DT_NULL`. Accept
`DT_HASH`, `DT_STRTAB`, `DT_SYMTAB`, `DT_STRSZ`, `DT_SYMENT`, `DT_DEBUG`,
`DT_FLAGS` without `DF_TEXTREL`, `DT_GNU_HASH`, and `DT_FLAGS_1` as metadata.
Allow only zero values for `DT_PLTRELSZ`, `DT_PLTREL`, `DT_JMPREL`,
`DT_RELA`, `DT_RELASZ`, `DT_RELAENT`, `DT_REL`, `DT_RELSZ`, `DT_RELENT`,
`DT_RELRSZ`, `DT_RELR`, `DT_RELRENT`, `DT_RELACOUNT`, and `DT_RELCOUNT`.
Reject `DT_TEXTREL` and unsupported tags. The kernel link must be PIC and
relocation-free. Keep a separate `llvm-readelf -r` check.

The Task 0 probe used Clang and LLD 21.1.8 (Ubuntu package `1:21.1.8-6ubuntu1`).
Assemble with `--target=aarch64-unknown-none-elf -fintegrated-as` and link with
`-pie --no-dynamic-linker -z max-page-size=4096`. The probe linker script used
explicit RX, R, and RW `PT_LOAD` entries and discarded the synthetic sections
`.dynamic`, `.dynsym`, `.dynstr`, `.gnu.hash`, and `.hash`.

| Segment | File offset | Virtual and physical address | File size | Memory size | Alignment | Sections |
| --- | --- | --- | --- | --- | --- | --- |
| RX `PT_LOAD` | `0x1000` | `0x1000` | `0x10` | `0x10` | `0x1000` | `.text` |
| R `PT_LOAD` | `0x2000` | `0x2000` | `0x8` | `0x8` | `0x1000` | `.rodata` |
| RW `PT_LOAD` | `0x3000` | `0x3000` | `0x8` | `0x18` | `0x1000` | `.data`, `.bss` |

The probe was `ET_DYN` with `e_entry == kernel_entry == 0x1000`. Its only
non-loadable named sections were `.comment`, `.symtab`, `.shstrtab`, and `.strtab`.
It had no interpreter, TLS, dynamic section, relocation records, or undefined symbols.

## Bounded memory-map and exit protocol

All filesystem reads, ELF/FDT copies, boot-info allocation, kernel-stack allocation,
and exception-stack allocation finish before final map acquisition. The memory-map
buffer starts at 64 KiB; if too small, grow to `max(required + 64 KiB, 2 * capacity)`
with checked arithmetic, capped at 1 MiB and no more than five growth operations.
After allocation/growth, reacquire the map because allocations change its key.

For a successful `GetMemoryMap`, accept only: non-null aligned buffer, returned bytes no
greater than capacity, nonzero descriptor stride at least 40 bytes, returned size an
exact multiple of descriptor stride, and the supported descriptor revision. Preserve
the returned stride and revision; do not assume the C structure size from the old tree.
The production loader calls `ExitBootServices(image_handle, map_key)` immediately
using that exact returned key. The interval allows local validation and stores and
contains no firmware or device access. On
`EFI_INVALID_PARAMETER`, reacquire with `GetMemoryMap` and retry within the bound. UEFI
allows firmware to partially shut down after a failed first exit; after that point use
only the required map reacquisition, memory allocation if the map buffer must grow, and
the next exit call. Do not `FreePool`, close files, print with `OutputString`, or return
to the caller after the first exit attempt. Any terminal exit failure masks interrupts
and waits locally. A map-capacity failure returns an error before the first attempt or
halts locally after it. [UEFI 2.11, ExitBootServices](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html#efi-boot-services-exitbootservices)

The FDT is optional in the ABI. If the `EFI_DTB_TABLE_GUID` table exists, allow exactly
one instance; duplicates fail closed. Before reading its header, obtain a bounded
preliminary memory map and prove the 40-byte header range is inside a readable RAM
descriptor. Validate magic `0xd00dfeed`, total size 40 bytes–256 KiB, checked end address,
and prove the complete DTB range is covered only by readable RAM descriptors (no gaps or
non-RAM descriptor). Copy the blob into loader-owned pages before ExitBootServices. Any
present-but-invalid/unreadable FDT fails before exit and runs cleanup. If no FDT entry
exists, continue only for the QEMU virt profile with `FDT_VALID` clear; any non-QEMU
profile requires a supported hardware description. No FDT node parsing is part of this
phase.

### Stale-key QEMU evidence

UEFI AArch64 guarantees identity mapping of RAM in the firmware memory map and leaves
other mappings undefined. The EFI loader uses no UART MMIO after the first exit
attempt. This applies on both return paths from `ExitBootServices`. QEMU PL011 output
belongs to the kernel after successful exit and the MMU-off handoff. [UEFI 2.11, AArch64 platforms](https://uefi.org/specs/UEFI/2.11/02_Overview.html#aarch64-platforms)

Test-only EFI builds keep a 528-byte trace aligned to 8 bytes in writable EFI image
RAM. Before any final map acquisition, UEFI `OutputString` publishes one exact line
`K18 ARM EBS trace 0x<trace> 0x<halt_start> 0x<halt_end>`, where each value is the
16-digit lowercase hex encoding of a relocated physical address. The halt bounds form
the half-open interval containing the `WFE` and its loop branch.

| Offset | Width | Trace field |
| ---: | ---: | --- |
| 0 | 8 | ASCII bytes `K18EBST1` |
| 8 | 8 | Completed event count, little-endian u64 |
| 16 | 512 | Space for up to 16 consecutive 32-byte events |

Each event contains a little-endian u64 kind at offset 0, latest returned map key at
8, passed key at 16, and actual EFI status at 24. Record each successful
`GetMemoryMap`, including the preliminary FDT map, as kind 1 with zero passed key and
status. Record each completed exit call as kind 2 with the latest map key, the key
passed and raw `EFI_STATUS` returned by firmware. The runner expects `EFI_SUCCESS` as
zero and `EFI_INVALID_PARAMETER` as `0x8000000000000002`. Store each event before
publishing its count. Account for trace visibility to a physical RAM reader with
architected cache maintenance and barriers before halting, and the normal EFI image
clean on successful exit. The trace and key selection compile out of production and
add no fields to `boot_info` v1.

- **Recover once.** Save the key from map A, allocate and retain one test loader-data
  page, then acquire map B and verify its key differs from A. Immediately call the real
  `ExitBootServices` with A and observe the returned `EFI_INVALID_PARAMETER`. There is
  no service call between acquiring B and calling exit. Reacquire a fresh map, pass its
  exact key immediately, observe `EFI_SUCCESS`, and enter the kernel.
- **Exhaustion.** Use the same A, allocation, and B setup. Reuse A for five real exit
  attempts. Reacquire the map before each retry and verify that each fresh key differs
  from A. All five calls must return `EFI_INVALID_PARAMETER`. After the fifth result
  enters the trace, mask DAIF and enter a local `WFE` loop.
- **Host assertions.** Use the local QEMU monitor to read the physical trace RAM and
  sample the PC during or after guest execution. Recovery requires the saved A key, a different B
  key, the real invalid result, a newly retrieved key passed unchanged with a success
  result, and the kernel entry marker. Exhaustion requires all five invalid exit records
  paired with the corresponding successful map events, no kernel entry marker, and
  the observed guest PC within the published halt-loop interval. Silence or a timeout
  alone cannot establish a halt.

After the first exit attempt the only firmware calls allowed are `GetMemoryMap`,
necessary allocations for map buffer growth, and the next `ExitBootServices` call on
retry. The loader performs no UART MMIO, UEFI console call, cleanup, or EFI return during
that interval. After successful exit, all Boot Services calls are forbidden. [UEFI 2.11, ExitBootServices](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html#efi-boot-services-exitbootservices)

## Kernel handoff ABI, version 1

`boot_info` is 128 bytes, 8-byte aligned, little-endian. Address fields are physical
addresses equal to their flat addresses in the Phase 1 MMU-off kernel. Pointers remain
valid until the kernel memory phase explicitly releases their UEFI allocations.
The exact byte layout is:

| Offset | Width | Field | Contract |
| ---: | ---: | --- | --- |
| 0 | 8 | `magic` | ASCII bytes `K18BOOT1` |
| 8 | 4 | `version` | 1 |
| 12 | 4 | `size` | 128 |
| 16 | 8 | `memory_map` | Physical base of final map buffer |
| 24 | 8 | `memory_map_bytes` | Valid bytes, not allocation capacity |
| 32 | 8 | `descriptor_bytes` | Firmware-returned stride, >= 40 |
| 40 | 4 | `descriptor_version` | Firmware-returned version |
| 44 | 4 | `flags` | bit 0 = FDT_VALID; bit 1 = QEMU_VIRT_PL011; all other bits zero |
| 48 | 8 | `fdt` | Physical base of copied DTB, or zero |
| 56 | 8 | `fdt_bytes` | Exact DTB total size, or zero |
| 64 | 8 | `kernel_base` | Physical base of allocated contiguous ELF span |
| 72 | 8 | `kernel_bytes` | Allocated span size in bytes |
| 80 | 8 | `kernel_entry` | Physical/identity address of validated ELF entry |
| 88 | 8 | `kernel_stack_base` | Physical base of 64 KiB writable stack |
| 96 | 8 | `kernel_stack_bytes` | 65,536 |
| 104 | 8 | `uart_base` | `0x09000000` only when QEMU_VIRT_PL011 is set; otherwise zero |
| 112 | 4 | `platform_id` | 1 = QEMU virt profile; 0 reserved |
| 116 | 4 | `initial_el` | 1 or 2; the UEFI execution level at handoff |
| 120 | 8 | `exception_stack_base` | Physical base of dedicated 4 KiB exception stack |

EFI installs `ELR_ELx` and `SPSR_ELx` at its current UEFI level, scrubs the entry
registers, then executes `ERET` directly to the ELF entry:

- `x0 = boot_info physical pointer`; `x1`–`x29 = 0`; `x30 = efi_return_trap`, a
  non-returning label in the EFI image's identity-mapped allocation.
- `sp = kernel_stack_base + kernel_stack_bytes`, 16-byte aligned. The separately
  allocated exception stack is `exception_stack_base + 4096` and 16-byte aligned.
- The first ELF instruction executes at EL1h with DAIF fully masked. An EL2 source uses
  `ELR_EL2`/`SPSR_EL2`; an EL1 source uses `ELR_EL1`/`SPSR_EL1`; both target EL1h.
- Unexpected kernel return enters `efi_return_trap`, which masks DAIF and waits forever.
- The handoff is single-core. Other CPUs are not started.

Before ERET the loader cleans dirty ranges to PoC: EFI image containing the return trap,
loaded kernel span, final valid memory-map bytes, boot-info, copied FDT if present, the
64 KiB kernel stack, and the 4 KiB exception stack. Use architected cache-line sizes and
`DSB`/`ISB` sequencing. Then set `SCTLR_ELx.M/C/I=0` at the active EL; on the EL2 source
also set `HCR_EL2.VM=0`, and ensure `SCTLR_EL1.M/C/I=0` before entry. Follow Arm's
MMU-disable sequence and barriers before ERET. With stage-1 translation disabled,
addresses are flat and data accesses are Device-nGnRnE; the Phase 1 kernel is therefore
limited to aligned scalar memory operations, no atomics, and no unaligned accesses. It
makes no performance or W^X claim. This is a temporary QEMU diagnostic mode only.
Phase 2 owns page tables, RAM cacheability, MMIO attributes, and W^X.

## Entry and exception ABI

`kernel_entry` is the first ELF instruction at EL1h. It validates `boot_info`
magic/version/size and stack bounds, verifies `x1`–`x29` are zero, records/checks `x0`,
`sp`, `x30`, and `CurrentEL` in a test build, installs `VBAR_EL1 = k18_vectors`, executes
`isb`, and keeps DAIF masked. It uses only aligned scalar memory operations in the MMU-off
phase and prints `K18 ARM kernel entry v1` and `K18 ARM diagnostic UART ready` on QEMU
PL011. No UEFI service is called after ExitBootServices.

`k18_vectors` is exactly 2 KiB aligned, has 16 slots of 128 bytes, and covers synchronous,
IRQ, FIQ, and SError vectors from current EL using SP0, current EL using SPx, lower EL
AArch64, and lower EL AArch32. All slots branch to terminal record stubs and encode the
slot number. The handler first masks DAIF and switches to a dedicated 4 KiB fault stack;
it does not push to the potentially damaged interrupted stack. A 48-byte, 8-byte-aligned
`k18_fault_record` in writable kernel BSS is:

| Offset | Width | Field |
| ---: | ---: | --- |
| 0 | 8 | ASCII `K18FAULT` |
| 8 | 8 | vector slot index 0–15 |
| 16 | 8 | ESR for the active exception level |
| 24 | 8 | ELR for the active exception level |
| 32 | 8 | FAR for the active exception level |
| 40 | 8 | SPSR for the active exception level |

The handler stores the record before attempting output. It emits a stable prefix and
fixed-width hexadecimal values using a bounded PL011 `TXFF` poll (at most 65,536 reads
per character). If output cannot progress, it skips the remaining text and waits. A
fault during record/output observes a `fault_active` guard and waits without recursion.
No vector returns via ERET in Phase 1. Synchronous BRK recovery from the old C test is
not part of this design.

## Exact safety and correctness invariants

1. No untrusted file/header/descriptor size participates in address arithmetic before
   checked bounds and overflow checks succeed.
2. The kernel entry is 4-byte aligned and lies in file-backed executable load data.
   The entry and all retained pointers are inside allocated, identity-mapped ranges.
3. No dynamic ELF relocation is applied. The kernel is relocation-free by construction;
   incompatible link output fails build checks.
4. Before the first `ExitBootServices` attempt, all opened file/root handles are closed
   and all temporary pools/pages are freed on any failure, in reverse allocation order.
   After the first attempt, no cleanup/free path runs.
5. The loaded kernel ELF is SHA-256 pinned in the EFI image and checked before parsing
   or transfer. This only protects the kernel relative to a trusted EFI image.
6. No code performs a Boot Services call between successful final `GetMemoryMap` and
   the corresponding `ExitBootServices` call.
7. Exit attempts are bounded: one initial call plus no more than four retries. Only an
   invalid map key retries; post-attempt failures never return to EFI or free buffers.
8. The descriptor stride is used as the iterator stride, never replaced with a local
   structure size. Map buffer capacity and returned bytes remain distinct.
9. Every handoff stack top is 16-byte aligned; only the allocated kernel stack becomes
   the kernel's `sp`. Exception handling uses its own allocated stack at boot-info
   offset 120.
10. EL2 is not assumed absent. The loader records the UEFI EL, then uses current-level
    ELR_ELx/SPSR_ELx and ERET so the first kernel instruction always runs at EL1h;
    EL0/EL3 entry is rejected/parked, not interpreted as EL1.
11. `VBAR_EL1` is installed and synchronized before any test fault or interrupt exposure.
   DAIF remains masked for this phase.
12. Terminal exceptions record state before diagnostic output, avoid firmware and C, and
    cannot resume a faulting instruction.
13. PL011 MMIO access is made only when `platform_id=1` and `QEMU_VIRT_PL011` is set;
    this profile is not presented as portable UART discovery.
14. The EFI and ELF product link inputs are `.S` objects only; host test programs never
    become product objects.
15. Before ERET, the loader cleans every retained dirty range to PoC, disables active-EL
    SCTLR.M/C/I and (from EL2) HCR_EL2.VM, with required barriers. Phase 1 uses only
    QEMU's MMU-off flat-address diagnostic mode: aligned scalar accesses, no atomics,
    and no performance/W^X claim. Phase 2 owns page tables, cacheability, MMIO attributes,
    and W^X.

## Acceptance criteria

- `make qemu-check` creates a FAT image containing `BOOTAA64.EFI` and raw `KERNEL.ELF`,
  boots on QEMU `virt`/AAVMF, and observes ordered firmware load/pin markers plus both
  kernel PL011 markers. Reaching the kernel entry itself proves `ExitBootServices`
  succeeded; the firmware must not print or call services between the final map read
  and exit just to emit an exit marker.
- `make qemu-stale-map-check` reads the test-only EFI image RAM trace using QEMU
  control. Recovery observes one genuine stale-key failure, a successful fresh-key
  retry, and the kernel marker. Exhaustion observes exactly five real invalid exit
  returns and a PC within the published DAIF-masked WFE loop, with no kernel marker.
- A kernel byte changed after the build pin is generated causes
  `K18 ARM kernel SHA-256 pin mismatch` before ELF parsing, map acquisition, or handoff.
  Assembly SHA-256 passes known vectors including empty, `abc`, and multi-block inputs.
- `make qemu-fault-check` builds a test ELF that faults after vector installation;
  QEMU sees the expected record magic, vector index, ESR/ELR/FAR/SPSR, and no normal
  success marker. The emulator remains halted until the harness timeout terminates it.
- Host harness tests pass with complete output and fail for missing/reordered markers,
  QEMU early exit, timeout, oversized output, malformed image setup, and fault-test
  success marker leakage.
- Negative ELF fixtures for wrong class/endian/machine/type, truncated header/table,
  invalid segment bounds/overflow, W+X, overlapping pages, out-of-range or misaligned
  entry, forbidden program headers, and oversized file/span are rejected before
  ExitBootServices.
- `make elf-validator-check` boots the standalone assembly-only EFI test application in
  QEMU and exercises the same `k18_elf_validate` routine as the loader against positive
  and negative ELF fixtures. A malformed loader-path ELF with a matching generated
  SHA-256 pin is rejected before ExitBootServices. The Task 0 host checker tests remain
  a separate cross-check.
- Entry-state tests inspect registers at the first kernel instruction: x0 is boot_info,
  x1-x29 are zero, x30 is the EFI-image return trap, SP is aligned, and CurrentEL is EL1h.
- FDT tests cover absence in the QEMU-only profile, duplicate entries, unreadable or
  out-of-range headers, malformed totalsize, and ranges not wholly covered by readable
  RAM descriptors. Invalid present FDTs fail before ExitBootServices and clean up.
- Statically inspect PE/COFF and ELF metadata, disassembly, and link maps. Product
  objects are assembly-only, ELF is relocation-free, `kernel_entry` is ELF entry, and
  no C runtime, import, undefined symbol, or interpreter is present.
- QEMU tests cover the implementation under the pinned toolchain only. No claim is made
  about physical hardware, Secure Boot, or performance in this milestone.

## References

- [UEFI Specification 2.11, Boot Services](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html): `GetMemoryMap`, descriptor stride, map keys, allocation, and `ExitBootServices` retry semantics.
- [UEFI Specification 2.11, AArch64 platform overview](https://uefi.org/specs/UEFI/2.11/02_Overview.html): identity mapping and AArch64 firmware environment.
- [UEFI Specification 2.11, EFI System Table and Devicetree Tables](https://uefi.org/specs/UEFI/2.11/04_EFI_System_Table.html): configuration table and `EFI_DTB_TABLE_GUID`.
- [Arm Base Boot Requirements, DEN0044 Issue I, §6.3.1](https://documentation-service.arm.com/static/68512137d12d1a1df64f239d#page=17): UEFI images can run at EL1 or EL2; system firmware uses the highest non-secure level.
- [Arm AArch64 Exception Model guide, §6](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/Exception%20model.pdf): `VBAR_ELx`, 2 KiB table organization, vector offsets, and need to program vectors before enabling interrupts.
- [Arm AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst): register roles and 16-byte stack alignment at memory accesses/public interfaces.
- [UEFI Specification 2.11 Devicetree Tables](https://uefi.org/specs/UEFI/2.11/04_EFI_System_Table.html): DTB configuration-table GUID and physical table ownership.

The QEMU PL011 base and FDT availability and the cache/MMU transition sequence still
require implementation-time QEMU confirmation. The production kernel link must repeat
the probe's ELF contract checks. The selected Phase 1 transition deliberately avoids relying
on lower-EL mappings: clean retained ranges, disable translation/caches at the active
EL, clear HCR_EL2.VM where applicable, then ERET into the QEMU-only MMU-off diagnostic
kernel. Arm documents flat addressing and Device-nGnRnE data accesses with stage 1
translation disabled ([AArch64 memory](https://documentation-service.arm.com/static/63a43e333f28e5456434e18b?token=#page=11)); Phase 2 must establish proper mappings and memory attributes. The generated kernel pin prevents an attacker from changing only the kernel file; build/release trust in the EFI image remains an explicit external requirement.
