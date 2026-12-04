# K18 ARM Phase 2: FDT, Memory, MMU, and Platform Discovery

## Intent

Phase 1 now enters a hand-written AArch64 kernel at EL1h with a bounded boot ABI,
memory-map snapshot, optional copied DTB, allocated stacks, and terminal exception
vectors. Translation and caches are disabled, so the kernel uses flat addresses and
Device-nGnRnE behavior for all memory. That is a temporary QEMU diagnostic mode. Phase 2
adds the memory and platform foundation required before any virtio DMA or network code.

All shipped EFI and kernel code remains hand-written AArch64 assembly. Python and shell
remain build and test tools. Phase 2 supports the pinned QEMU `virt` + AAVMF profile
first; it does not claim generic UEFI board support.

## Goals

- Independently validate the complete FDT before using any node property.
- Discover the QEMU profile, PL011, and virtio-MMIO windows from FDT data rather than
  fixed product addresses.
- Treat the final UEFI memory map as the authority for usable RAM and MMIO ownership.
- Provide a fixed, bounded page allocator that uses only validated conventional RAM and
  excludes all retained objects and FDT reservations.
- Build EL1 stage-1 page tables with Normal cacheable RAM, Device MMIO, read-only
  executable kernel text, read-only non-executable data, writable non-executable data,
  and guard pages around kernel and exception stacks.
- Switch from the Phase 1 MMU-off identity path to the new EL1 translation regime with
  caches enabled and architecture-required barriers.
- Expose a bounded polled monotonic counter for timeout code. This phase does not enable
  timer interrupts.
- Prove the map and permission behavior under QEMU/AAVMF, including EL1 and EL2 firmware
  starts.

## Non-goals

- No virtio driver, DMA queue, network stack, packet processing, TLS, HTTP, SMP, EL0,
  Secure Boot, physical-board claim, or performance claim.
- No arbitrary bus bridge translation, PCI, IOMMU, ACPI, hotplug, 16/64 KiB granules,
  high-half kernel, demand paging, copy-on-write, or user mappings.
- No recycling of general allocator pages in the first version. Network buffers will
  later use fixed pools with explicit ownership.
- No timer IRQ or scheduler. Timekeeping is a read-only counter interface.

## Design choices

| Choice | Options considered | Call |
| --- | --- | --- |
| Platform scope | Generic board enumeration immediately; QEMU-only profile; fixed addresses | Start with QEMU `virt`, but require FDT discovery for PL011 and virtio. QEMU documents that non-RAM device locations may change and should be read from its generated DTB. This gives runnable evidence while removing fixed-address assumptions. |
| RAM authority | FDT `/memory`; UEFI map; union of both | Use the final UEFI memory map as the only allocator authority. FDT memory descriptions are cross-check data, never permission to allocate. Exclude FDT reservation entries and `/reserved-memory` ranges even when UEFI labels those pages conventional. |
| MMIO authority | Trust arbitrary FDT `reg`; require UEFI MMIO descriptors; whitelist plus non-RAM checks | Require a supported compatible string, a bounded FDT `reg`, no overlap with any RAM descriptor, and full coverage by EFI `MemoryMappedIO` descriptors before mapping. This proof applies to the entire page-rounded interval that the page tables will map, not only the raw FDT register bytes. First run a concrete AAVMF/QEMU probe for the PL011 and virtio ranges. If AAVMF omits a descriptor, do not silently map the device: keep that aperture unmapped and fail platform activation with a RAM-readable boot diagnostic. Any future exception requires a documented platform-specific contract and a separate review. |
| Translation | Keep MMU off; build a generic virtual memory manager; use an identity map first | Use 4 KiB pages, EL1 TTBR0 with a 39-bit VA space and identity mappings for retained physical objects. Keep regular RAM RW/XN by default, then apply ELF segment permissions. Map only FDT-approved, descriptor-verified MMIO as Device-nGnRnE. Add high virtual aliases for the two stacks with unmapped guard pages, switch SP after the MMU is on, and keep the rest identity-mapped. This avoids requiring a high-half kernel or changing boot-info v1. |
| Allocator | General heap; fixed freelist; bounded extent cursor | Use a fixed sorted list of conventional-RAM extents and a monotonic first-fit page allocator. Validate descriptor arithmetic, reject overlapping/ambiguous extents, subtract FDT reservations, return zeroed page-aligned runs, and never free in Phase 2. Simplicity and bounded behavior matter more than reclaiming a small amount of RAM at this stage. |
| Timer | Poll-only counter; physical timer interrupt; virtual timer interrupt | Read `CNTFRQ_EL0` and `CNTPCT_EL0`; expose ticks and frequency only. When firmware starts at EL2, normalize `CNTHCTL_EL2.EL1PCTEN` before ERET and verify access under QEMU. No interrupt is enabled. Arm specifies that EL2 may trap EL1 counter accesses, so this is part of the EL2 transition contract. |

## Threat model and invariants

Inputs include the firmware-provided DTB, the UEFI memory-map snapshot, the Phase 1
boot-info record, and QEMU-emulated device metadata. Bounds and malformed data are
treated as hostile even though the test profile is firmware supplied. The kernel has no
cryptographic trust in a DTB merely because it is valid. Phase 1's EFI pin protects the
kernel relative to a trusted EFI image; it does not authenticate the firmware or DTB.

1. Validate all FDT header offsets, block sizes, string offsets, token lengths, and
   address/size arithmetic before dereferencing or adding them.
2. Accept only FDT version 17-compatible layouts for this phase. Require one root,
   balanced node tokens, a terminating FDT_END, bounded depth/node/property/token counts,
   valid NUL-terminated names, and no duplicate properties used for security decisions.
3. Require every discovered register interval to be nonempty, nonwrapping, within the
   selected physical-address limit, disjoint from RAM, and covered by the required UEFI
   MMIO descriptor before any page-table entry is created. Calculate the page-rounded
   mapping start and exclusive end with checked arithmetic; require the complete rounded
   interval to be covered by one or more contiguous `MemoryMappedIO` descriptors and to
   overlap no RAM descriptor. Reject a device window if rounding includes any uncovered,
   RAM, or differently typed page, even when the raw FDT `reg` bytes themselves pass.
4. Allocate only pages covered by UEFI `EFI_CONVENTIONAL_MEMORY`, after sorting and
   checking descriptor ranges. Never allocate EFI runtime, unusable, reserved, ACPI,
   persistent, MMIO, or unknown types. Preserve Phase 1 loader allocations.
5. FDT memory-reservation entries and static `/reserved-memory` `reg` ranges are removed
   from allocator extents. Dynamic `/reserved-memory` `size` allocation is rejected in
   this profile unless a later design implements its allocation semantics.
6. Map all ordinary RAM as Normal, inner-shareable, write-back/write-allocate, RW and
   execute-never by default. The kernel's validated RX, R, and RW segments receive
   exact page permissions; no physical page has a writable executable mapping.
7. Map a device page only as Device-nGnRnE and execute-never. No RAM address is ever
   mapped with a Device attribute. No unrecognized MMIO FDT range is mapped.
8. Map the FDT read-only and execute-never. Map boot-info and the UEFI map read-only
   after allocator initialization. Page tables and runtime globals are RW/XN.
9. Keep DAIF masked through table setup and transition. Install/synchronize VBAR_EL1
   before a faultable page-table or timer probe. A translation fault writes the existing
   terminal record and halts; no recovery from an invalid mapping is attempted.
10. Before enabling SCTLR_EL1.M/C/I, ensure the current instruction address, current
    identity stack, vector code/record/stack, page tables, boot-info, map, FDT, kernel,
    and selected UART all have the intended valid mappings and attributes.
11. Use one CPU only. No atomics or inter-CPU TLB/cache maintenance are needed in this
    phase. SMP requires its own memory-ordering and shootdown design.
12. Never access EFI Boot Services after the Phase 1 `ExitBootServices` success.

## FDT format and parser contract

Input is `boot_info.fdt` plus `boot_info.fdt_bytes`. Revalidate the complete blob in the
kernel; do not rely on the loader's 40-byte header check as a full parse. The parser
returns a private fixed-layout platform record and status. It performs no allocation,
firmware call, MMIO access, or input writes.

Validate the 40-byte big-endian header, magic, totalsize, version/last-compatible
version, block offsets and lengths, required alignments, and non-overlap of the reserve,
structure, and strings blocks. Parse reserve pairs only until a bounded zero/zero
terminator. The structure parser recognizes BEGIN_NODE, END_NODE, PROP, NOP, and END;
all other tokens fail. Enforce a maximum depth of 32, 512 nodes, 4096 properties, 8192
tokens, and 256 KiB total size. The builder may lower these limits if QEMU's generated
DTB and test corpus still fit. Check every node-name terminator and 4-byte padding span,
every property payload range, every name offset and NUL terminator in the strings block,
and every string-list terminator. Unknown properties are skipped only after full bounds
validation. Cell-count properties have a four-byte big-endian value. The bounded
parser accepts address counts 0–3 and size counts 0–2 so it can retain declarations
such as those on PCI buses, interrupt controllers, and `/cpus`.

The first profile accepts only the expected QEMU `virt` root compatible. Discovery
requires 1- or 2-cell address and size widths at the root and on each bus whose
`reg` or `ranges` it interprets. Only explicit identity `ranges` is supported for
device buses. Static `/reserved-memory` widths must match the validated root widths.
Required discovered devices are:

- Exactly one enabled `arm,pl011` node. Its `reg` tuple gives base and length. Require a
  range at least large enough for the implemented PL011 registers. Compute the
  page-rounded interval with overflow checks; prove that entire interval is covered by
  `MemoryMappedIO` descriptors and overlaps no RAM before mapping it.
- Zero or more enabled `virtio,mmio` nodes, capped at 32. Each must have one valid
  nonempty `reg` interval within the QEMU virtio-MMIO transport window limit and a
  syntactically valid interrupt property. Phase 2 records these devices but does not
  touch them. Duplicate or overlapping device windows fail.
- One `arm,armv8-timer` compatible node may be recorded for later interrupt support;
  Phase 2's polling counter does not enable its PPI.
- `/memory` `reg` tuples are checked for arithmetic validity and overlap with the UEFI
  memory-map view. They do not add memory to allocator extents.
- `/memreserve/` entries and static `/reserved-memory` child `reg` ranges are bounded,
  nonwrapping exclusions. Unsupported dynamic reservations fail rather than being
  ignored.

For `compatible` string lists, `status`, `reg`, `#address-cells`, `#size-cells`, and
`ranges`, reject malformed values and duplicates when they affect the selected path.
Disabled devices are not candidates. A missing FDT is an error in Phase 2. The Phase 1
QEMU-absence exception is removed once the loader integration for this phase is ready.

Private assembly interfaces (AAPCS64, inputs are listed per routine):

- `k18_fdt_validate(x0=blob, x1=bytes, x2=workspace) -> x0=status` validates and fills
  the bounded parsed-node table and reservation list.
- `k18_platform_discover(x0=parsed_tree, x1=boot_info, x2=platform_out) -> x0=status`
  resolves the QEMU profile, UART, virtio apertures, timer node and memory cross-check.
- `k18_memory_init(x0=boot_info, x1=platform_out, x2=memory_state) -> x0=status` validates
  final map descriptors, subtracts reservations/retained objects, and builds bounded
  usable extents.
- `k18_page_alloc(x0=page_count, x1=alignment_pages, x2=max_pa_exclusive) -> x0=base`
  returns a zeroed run or zero on failure. Allocations are monotonic and never freed in
  this phase.
- `k18_mmu_build(x0=boot_info, x1=platform_out, x2=memory_state) -> x0=status` allocates
  and fills the translation tables without enabling them.
- `k18_mmu_enable(x0=ttbr0_pa, x1=tcr_value, x2=mair_value,
  x3=kernel_stack_alias_top) -> noreturn` is entered with a tail `b`, not `bl`. It installs
  the table regime, synchronizes TLBs, enables M/C/I and WXN, switches SP to the already
  active guarded alias, then branches to the distinct identity-mapped symbol
  `k18_mmu_enabled_continue`. Before entering it, the caller stores the exception-stack
  alias top in the mapped kernel-private runtime variable used by the vector handler. It
  never returns through LR.
- `k18_clock_frequency() -> x0=Hz` and `k18_clock_read() -> x0=counter ticks`; zero
  frequency or inaccessible/trapped counter is a platform-init failure.

## Memory and translation design

### Physical-address profile

Read `ID_AA64MMFR0_EL1.PARange` and compute the usable output-address width. The QEMU
profile requires at least 32 output-address bits and rejects any UEFI/FDT region above
the selected supported width. Use 4 KiB granules and a 39-bit TTBR0 VA range. The root
table and all lower tables are page-aligned and allocated from validated conventional
RAM. Translation-table entries are constructed by masks and checked fields, never by
unchecked shifts of DTB values.

Select MAIR index 0 for Normal WBWA memory and index 1 for Device-nGnRnE. Use inner
shareability for Normal RAM; use the architecturally appropriate non-cacheable Device
attributes for MMIO. Enable access flag for every valid entry. Keep EL0 access disabled.
Use PXN/UXN for non-code; use AP read-only for `.text` and `.rodata`; use writable,
execute-never for `.data`, `.bss`, stacks, page tables, allocator state, and ordinary
RAM. Set SCTLR_EL1.WXN so writable mappings cannot execute even if a builder makes a
mistake. Reject a W+X input segment before mapping.

The initial map is identity based so the current PC, boot-info pointers, and retained
memory-map addresses remain valid across the transition. Normal RAM receives WBWA
RW/XN mappings. The loaded kernel span is remapped page-by-page to match its RX/R/RW
PT_LOAD boundaries, using link-defined segment symbols already present in the kernel
ELF; no runtime ELF relocation or parser is added. Boot-info, DTB, and final memory map
become RO/XN after parsing. The EFI image/firmware runtime range is not mapped because
the kernel has already validated x30 and does not call or return to EFI. Conventional
RAM remains RW/XN so the allocator can access newly allocated page-table pages.

Map only the FDT-approved PL011 aperture and selected GIC distributor/redistributor
apertures as Device memory when the product needs them. Phase 2 uses no GIC interrupt;
whether GIC windows need mapping in the first build can be settled from the test needs.
Virtio windows are recorded but remain unmapped until the driver phase. This prevents
accidental MMIO access and delays DMA-related cache policy until a separate design.

For stack guards, create a small fixed virtual arena below the 39-bit TTBR0 limit. Map
the existing physical kernel and exception stack pages RW/XN at high aliases, leaving at
least one unmapped page before and after each alias. The Phase 1 identity stack mappings
may remain during bootstrap; the running SP moves to the alias immediately after MMU
enable, so natural stack underflow/overflow crosses a translation fault. Store the
exception-stack alias in a kernel-private runtime variable and update the vector handler
to use it; keep boot-info v1 fields as the original physical values. Tests must prove
both guard faults reach the terminal record without writing into adjacent mapped pages.

Build all tables while the Phase 1 MMU is still off. With interrupts masked and vectors
installed, finish table writes, execute `DSB SY`, write MAIR/TCR/TTBR0, invalidate the
EL1 TLB with the required `DSB`/`TLBI`/`DSB`/`ISB` sequence, and program SCTLR_EL1
M/C/I/WXN. `k18_mmu_enable` is a noreturn handoff: it has no prologue, spills, push/pop,
or return path. It keeps the current code and old physical stack identity-mapped during
the transition, executes `ISB`, then loads SP from the caller-supplied guarded-alias top
and immediately branches to `k18_mmu_enabled_continue`. No instruction after the SP
write may read or write the old stack; stack use resumes only at the continuation, where
the guarded alias is active. The continuation is itself identity-mapped executable
kernel text. This avoids relying on an LR saved on the old stack and makes the control
flow explicit. The exact register encoding and enable order must be checked against the
Arm architecture guide and tested on both firmware source levels. Do not claim generic
cache coherency or DMA safety from the QEMU tests.

### Concrete AAVMF/QEMU MMIO-descriptor probe

Before enabling any dynamic device mapping, create a test-only QEMU guest probe that
reads the **final** Phase 1 UEFI map already passed in `boot_info`, decodes descriptors
using the firmware-returned stride, and prints/records the types and ranges covering:

- the FDT-discovered PL011 register window;
- every FDT-discovered virtio-MMIO register window;
- the RAM start and end.

The host QEMU test independently reads the same map bytes through the existing QMP
physical-memory mechanism and compares the guest report. Acceptance requires complete
coverage of the **page-rounded mapping interval** for each selected UART and virtio
window by EFI `MemoryMappedIO` descriptors, no overlap of that rounded interval with any
RAM descriptor, and all RAM ranges classified separately. A descriptor covering only
the raw register bytes is insufficient when the mapped 4 KiB page extends beyond it.
Run with pinned QEMU/AAVMF, including the configured virtio-net device, and save the
descriptor report in the implementation evidence. Do not infer descriptor coverage from
FDT alone or from a hard-coded address.

If AAVMF does not describe a required MMIO interval as `MemoryMappedIO`, the safe
fallback is to leave that interval unmapped and fail platform activation before any
device access. Continue only the CPU-only page-table and timer tests. Do not silently
fall back to “not RAM means MMIO.” A later platform-specific exception must document the
firmware contract, add an explicit compatible-and-range whitelist, and pass its own
security review.

## Timer behavior

`k18_clock_read` reads `CNTPCT_EL0`; `k18_clock_frequency` reads `CNTFRQ_EL0`. The
counter must be nonzero, frequency must be in a plausible bounded range, and successive
reads must be monotonic modulo 64-bit wrap for intervals below 2^63 ticks. Consumers
compare bounded deadlines with wrap-safe subtraction. From EL2, the EFI handoff path
sets `CNTHCTL_EL2.EL1PCTEN` and leaves EL2 with the existing explicit non-VHE HCR state;
EL1 startup is checked directly. No timer PPI is unmasked and no interrupt is enabled.
This is a timeout clock, not wall time.

## Test and acceptance plan

Host tools may generate deterministic DTB fixtures and independently inspect the
expected property/index/range outcome. QEMU executes the assembly parser, allocator,
table builder, MMU transition, permission probes and timer read. Tests do not substitute
host-parser success for guest-assembly behavior.

- FDT accept/reject corpus: valid QEMU profile; reordered nodes/properties; multiple
  compatible strings; optional status; all supported address/size-cell widths; malformed
  BE fields; bad offsets/overlap/alignment; truncated strings/tokens; unterminated names;
  invalid padding; duplicate required properties; unbalanced nodes; bad END placement;
  over-depth/tree/token/node/property limits; duplicate UART; disabled UART; nonidentity
  ranges; malformed `reg`, `interrupts`, memory and reserved-memory; address wrap; and
  MMIO overlap with RAM.
- AAVMF map probe as specified above, on EL1 and EL2 starts, with and without a virtio-net
  transport. Verify no UART/virtio page table entry exists when descriptor proof fails.
- Allocator corpus: unordered but valid descriptors; zero pages; page-count shift wrap;
  descriptor end overflow; overlaps; exhaustion; alignment; maximum-PA bound; FDT
  reservation subtraction; retained-object collision; attempts to allocate from runtime,
  MMIO, unusable, or unknown types; fixed extent-table exhaustion.
- Table audit: QMP reads page-table pages and the guest emits a compact mapping summary.
  Verify normal WBWA identity RAM, no Device mapping over RAM, Device-nGnRnE only on
  approved MMIO, no user access, kernel text RO/X, rodata RO/XN, writable sections
  RW/XN, stacks/page tables RW/XN, FDT/map/boot-info RO/XN, unmapped stack guards, and no
  W+X physical alias. The continuation marker reports SP and must show it inside the
  guarded kernel-stack alias. Inspect disassembly from SCTLR.M enable through the
  continuation to confirm that after `mov sp, alias_top` there is no stack load/store,
  push/pop, or return before the branch reaches the continuation.
- Fault probes: test-only writes to `.text`/`.rodata`, execute from `.data`, and access
  each guard page. Each must produce the expected data/instruction abort record and
  remain in the terminal halt; a normal marker or silent timeout alone cannot pass.
- Timer: nonzero bounded frequency; monotonic counter across repeated reads and MMU
  enable; timeout elapsed checks. Run EL1 and EL2 firmware starts. No IRQ assertion is
  part of this phase.
- Final gate: normal QEMU handoff with dynamic PL011, all existing Phase 1 regressions,
  clean deterministic build, host suite, full assembly-only object/map checks, PE/ELF
  metadata and map audit, and fresh independent implementation review.

## Suggested implementation tasks

1. **MMIO map probe and FDT parser.** First prove AAVMF descriptor classification. Add
   deterministic FDT fixtures and a standalone guest assembly parser test. Freeze the
   private parser/platform record only after the fixture/QEMU profile passes.
2. **Platform discovery and retained-memory normalization.** Resolve PL011, virtio, timer,
   RAM, and reservations. Keep only the QEMU virt profile; remove the Phase 1 hard-coded
   UART use after the parser is ready. Validate against final UEFI map and QMP device
   ranges.
3. **Fixed allocator.** Validate/sort conventional memory extents, subtract reserved
   intervals, implement bounded zeroing run allocations, and test exhaustion/overflow.
4. **EL1 MMU tables and aliases.** Build stage-1 tables with typed attributes, map current
   code/data and retained ranges, apply ELF permissions, add guarded stack aliases, and
   prove every mapping through host QMP readback.
5. **MMU/cache transition and permission faults.** Enable the table regime, switch stack
   aliases, run RO/NX/guard probes, then run all Phase 1 boots from both entry levels.
6. **Polled counter and final Phase 2 integration.** Enable `CNTPCT_EL0` access from EL2,
   test the monotonic counter, update build/CI/docs, and run a whole-scope security review.

Each implementation task has a dedicated brief, commits its own scoped change, runs its
focused host/QEMU checks, and receives a fresh independent review before the next task
depends on it. Build integration stays separate until the parser/allocator/MMU components
are independently runnable.

## Known uncertainties to resolve during implementation

- Whether pinned AAVMF exposes all selected FDT MMIO windows in its final UEFI map as
  `MemoryMappedIO`; the explicit probe is the first gate.
- Whether the QEMU-generated DTB uses only identity bus `ranges` for the chosen PL011 and
  virtio nodes and fits the parser limits. Save the exact DTB hash and measured counts.
- Whether the Phase 1 static kernel linker layout provides page-aligned runtime symbols
  for the exact RX/R/RW boundaries. Confirm with `llvm-readelf -l` and a QMP map audit.
- Exact `ID_AA64MMFR0_EL1.PARange` and timer access behavior on pinned Cortex-A72 and
  VHE-capable QEMU `max`. Reject unsupported configuration; do not guess register bits.
- Whether boot-services memory should later join the allocator. Phase 2 uses only
  conventional memory to avoid lifetime assumptions; reclaiming more ranges is a later
  measured change.

## References

- [Devicetree Specification, flattened format](https://devicetree-specification.readthedocs.io/en/latest/chapter5-flattened-format.html) and [device-tree nodes](https://devicetree-specification.readthedocs.io/en/latest/chapter3-devicenodes.html): block ranges, tokens, strings, `reg`, `ranges`, and reserved-memory rules.
- [QEMU Arm `virt` platform](https://www.qemu.org/docs/master/system/arm/virt.html): generated DTB, device-location discovery, virtio-MMIO transports, and QEMU-specific limits.
- [Arm AArch64 memory-management guide](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/LearnTheArchitecture-MemoryManagement-101811_0100_00_en.pdf): translation tables, TCR/TTBR/MAIR, TLB invalidation, and MMU enable behavior.
- [Armv8-A architecture registers, CNTHCTL_EL2](https://documentation-service.arm.com/static/6023d5362cb3723f202089b8#page=171): EL1 physical counter trap control and EL2 access policy.
- [UEFI 2.11 memory map and descriptor attributes](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html#efi-boot-services-getmemorymap): final map descriptors and their meaning.

## Phase boundary

Phase 2 ends when the kernel reliably parses the tested QEMU DTB, allocates only
validated RAM, runs with MMU and caches enabled using audited W^X and Device mappings,
detects expected permission/guard faults, and reads a working monotonic counter on EL1
and EL2 firmware starts. Phase 3 may then begin virtio device initialization and DMA
ownership. Phase 2 success alone does not mean networking or full K18 behavior is
complete.

## Independent design review

- **Minor finding:** `k18_mmu_enable` was described as non-returning but also as
  branching back to its caller, leaving control flow and stack/LR use unclear at the
  moment translation becomes active.
- **Response:** The interface is now explicitly `noreturn`, entered by a tail branch,
  and transfers to the named `k18_mmu_enabled_continue` symbol after switching SP to the
  guarded alias. The transition routine has no return path or stack spills; no old-stack
  access is permitted after SP changes. The continuation remains in identity-mapped
  executable text and can use the new stack normally.

- **Minor finding:** The original MMIO rule required descriptor and non-RAM proof for
  the raw FDT register interval, which could allow a 4 KiB Device mapping to extend into
  an uncovered or differently typed neighboring area.
- **Response:** The rule now requires checked page rounding before mapping and requires
  the full page-rounded interval to be covered by contiguous EFI `MemoryMappedIO`
  descriptors and disjoint from every RAM descriptor. Partial-page descriptor coverage
  is rejected. The QEMU probe and acceptance criteria use the rounded interval too.
