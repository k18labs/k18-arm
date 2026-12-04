# K18 ARM Phase 2 Memory and Platform Implementation Plan

> **For agentic workers:** use `superpowers:subagent-driven-development`. A fresh implementer owns each task, followed by a fresh independent reviewer before dependent work starts. Steps use checkbox syntax for tracking.

**Goal:** Add validated QEMU platform discovery, a bounded RAM allocator, audited EL1 page tables with W^X and guard regions, a safe MMU transition, and a polled timer while keeping product code in handwritten AArch64 assembly.

**Architecture:** Keep Phase 1 boot ABI v1 and its verified EFI-to-kernel transition. Revalidate the copied FDT in the kernel, cross-check device ranges against the final UEFI memory map, allocate only conventional RAM after exclusions, construct 4 KiB/39-bit EL1 tables while translation is off, and enable them only after an independent map audit. Host scripts generate fixtures and inspect QEMU; they never stand in for guest assembly behavior.

**Tech Stack:** AArch64 `.S`, pinned Clang/LLD 21.1.8, GNU Make, Python standard library, QEMU 10.2.1, AAVMF 2025.11-3ubuntu7.4.

**Spec:** `docs/superpowers/specs/2026-12-03-phase2-memory-platform-design.md`

## Global Constraints

- Shipped EFI and kernel code is handwritten AArch64 assembly; Python and shell are build/test tools only.
- Keep Phase 1 boot-info ABI v1 unchanged; fields continue to contain physical addresses.
- Support QEMU `virt` + AAVMF first; do not claim generic boards or physical hardware.
- Accept only FDT v17-compatible layouts; total DTB size ≤256 KiB, depth ≤32, nodes ≤512, properties ≤4096, tokens ≤8192; a task may lower limits only after proving pinned QEMU DTB and fixtures fit.
- The final UEFI map is the sole allocator authority. Allocate only EFI conventional memory; subtract retained objects and all FDT reservations. Never recycle pages in Phase 2.
- Require checked page rounding and full EFI `MemoryMappedIO` descriptor coverage for every page-rounded device mapping; the rounded range must not overlap RAM. Missing proof means the device stays unmapped and platform activation fails before access.
- Use 4 KiB granules and a 39-bit TTBR0 VA range. Normal RAM is WBWA, inner-shareable, RW/XN by default; Device MMIO is Device-nGnRnE/XN. Preserve RO/X executable text, RO/XN rodata, RW/XN writable memory, EL0 disabled, and SCTLR.WXN.
- Map boot-info, DTB, and final map RO/XN after parsing. Keep code, vector, record, tables, current PC and active identity stack valid through the transition.
- Keep DAIF masked, one CPU only, and no timer IRQ. No Boot Services calls after ExitBootServices.
- Keep virtio-MMIO windows recorded but unmapped and untouched until a later DMA/virtio design.

## Review Focus

- Malformed FDT block lengths, offsets, strings, nesting, duplicates, cell widths, and arithmetic wrap must reject before any property is trusted. Tests belong to Task 2.
- A valid raw FDT `reg` must not authorize Device mapping unless the full page-rounded interval has valid MMIO descriptor coverage and no RAM overlap. Tests belong to Task 1 and Task 3.
- UEFI descriptor ordering, stride, overflow, overlap, reservations, and retained allocations must not create allocatable pages outside conventional RAM. Tests belong to Task 4.
- Table construction must reject W+X and attribute aliases, and leave both stack guard pages unmapped; QMP table audit belongs to Task 5 and guest fault tests to Task 6.
- MMU enable must not fault on the current instruction, vectors, exception record, active stack, boot-info, map, FDT, or UART; EL1 and EL2 start-level coverage belongs to Tasks 6–7.

## Ownership and dependency order

Task 0 establishes the local builder and is a prerequisite for every later task: Tasks 1–7 must use it to boot their own test artifacts before Task 8. After Task 0 is reviewed, Tasks 1 (MMIO map probe) and 2 (FDT parser/fixture corpus) may run in parallel because they own disjoint source, manifest, and test paths. Task 3 consumes both results; Tasks 3–7 then proceed sequentially because each freezes an interface used by the next. Task 8 integrates Make/CI/docs and performs the whole Phase 2 review after all subsystem reviews pass. Each task writes only `.superpowers/sdd/2026-12-03-phase2/task-N-report.md`; no task updates a shared progress file while Tasks 1 and 2 run in parallel. Task 8 aggregates task reports into the phase review register. These local evidence files are not product inputs. Commit only task-owned source, test, tooling, or integration files. No task edits another task's owned files.

## Task 0: Add one reusable local Phase 2 image builder

**Files:**
- Create `tools/build_phase2_variant.py` (manifest-driven EFI/kernel assembly builder)
- Create `tools/phase2-build/README.md` (the single manifest schema and command contract)
- Create `test/test_phase2_build.py`

**Consumes:** Existing pinned flags and object/provenance checks in `tools/build_phase1.sh`, `tools/check_assembly_only.py`, `tools/check_kernel_elf.py`, `tools/mk_kernel_pin.py`.

**Produces:** `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/<case>.json --out build/phase2/<case>`. It supports `efi-only`, `kernel-only`, and `efi-kernel` manifests. A manifest's `efi_sources` and `kernel_sources` arrays are the only source lists for that variant: the builder uses those exact arrays for compilation, response files, and the assembly-only checker. It must not introduce a second hardcoded source allowlist in Python or Make. For an `efi-kernel` manifest it builds the kernel first and generates the matching EFI pin from that exact kernel before compiling/linking the EFI image. Outputs include the executable(s), generated pin include, response files, maps, and tool logs under the requested build directory. All inputs are explicit `.S` paths under the repo; output paths stay under `build/phase2/`.

- [ ] Add builder contract tests before implementation for each mode, duplicate/foreign/non-`.S` source rejection, manifest path escape rejection, exact response/map input parity, per-kernel pin generation, and deterministic output metadata; confirm red because the builder is absent.
- [ ] Implement the JSON schema with `kind`, `efi_sources`, `kernel_sources`, `efi_entry`, `kernel_entry`, `defines`, and include paths. Parse once, then pass the same source arrays to Clang, the response-file writer, and the provenance checker. Keep linker response inputs and maps task-local.
- [ ] Require the builder to invoke the existing ELF checker and assembly-only/COFF checks where applicable. Do not weaken or duplicate their rules. A test-only EFI/kernel pair must be pinned to its exact test kernel; an `efi-only` parser test has no external-kernel pin.
- [ ] Run `python3 -m unittest discover -s test -p 'test_phase2_build.py' -v`. Build a minimal `efi-kernel` fixture twice into separate output directories and require identical EFI/ELF hashes and source maps.
- [ ] Commit only the builder, schema document, and its tests. Write Task 0 evidence to `.superpowers/sdd/2026-12-03-phase2/task-0-report.md`.

## Task 1: Probe the final UEFI map for QEMU device apertures

**Files:**
- Create `src/arm64/phase2_map_probe.S` (test-only kernel that reports final map descriptor coverage)
- Create `tools/qemu_mmio_map_probe.py` (QEMU/QMP orchestration and live FDT/map extraction)
- Create `test/test_qemu_mmio_map_probe.py` (output/parser/timeout/bounds tests)
- Create `tools/phase2-build/mmio-probe.json` (Task 1-only manifest)

**Consumes:** Phase 1 `boot_abi.inc`, `KERNEL.ELF` loader handoff, QMP `pmemsave` pattern from `tools/qemu_stale_map_smoke.py`.

**Produces:** An evidence report listing the exact live FDT PL011 and virtio register ranges, each 4 KiB page-rounded interval, final UEFI descriptor type/range covering it, and RAM ranges. No Phase 2 product mapping is authorized by a guessed address.

- [ ] Add host tests first for valid descriptor reports, partial page coverage, RAM overlap, wrong descriptor type, overflow, duplicate ranges, missing report fields, output overflow, and early QEMU exit; show red because the probe runner is absent.
- [ ] Implement the assembly probe using `boot_info.fdt`, `fdt_bytes`, map pointer/bytes, descriptor stride, and version. It reads only RAM and emits a bounded report through the Phase 1 QEMU UART.
- [ ] Implement the host runner to boot QEMU with a virtio-net device attached, read the same final map and live FDT through QMP, independently decode the relevant FDT `reg` values, and compare the guest report byte-for-byte. Require full rounded coverage by `MemoryMappedIO`, no overlap with RAM, and report all discovered virtio windows.
- [ ] Run on pinned QEMU/AAVMF with the normal block boot disk plus virtio-net. Save exact QEMU/AAVMF versions, DTB hash, and map report. If a required window lacks descriptor proof, record the blocked aperture and do not authorize a Device mapping; CPU-only MMU/timer work may still proceed.
- [ ] Run `python3 -m unittest discover -s test -p 'test_qemu_mmio_map_probe.py' -v`, then run `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/mmio-probe.json --out build/phase2/mmio-probe`, followed by `python3 tools/qemu_mmio_map_probe.py --efi build/phase2/mmio-probe/BOOTAA64.EFI --kernel build/phase2/mmio-probe/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`; require a matching guest/QMP report. Inspect the object/map to prove test-only assembly inputs.
- [ ] After the independent review passes, append the exact probe evidence to the Task 1 report, then commit only Task 1 source, test, and tool files.

## Task 2: Build the bounded assembly FDT validator

**Files:**
- Create `src/arm64/phase2_fdt_abi.inc` (fixed parser/platform-record constants and offsets)
- Create `src/arm64/fdt_validate.S`
- Create `src/arm64/fdt_test.S` and `src/arm64/fdt_test_efi.S` (standalone guest test wrapper)
- Generate `src/arm64/fdt_fixtures.inc` (assembly include emitted by the deterministic fixture generator)
- Create `tools/mk_fdt_fixtures.py`
- Create `tools/qemu_fdt_smoke.py`
- Create `test/test_fdt_fixtures.py` and `test/test_qemu_fdt.py`
- Create `tools/phase2-build/fdt-test.json` (Task 2-only manifest)

**Consumes:** Phase 1 assembly/runner conventions; all format bounds and supported compatible/cell rules in the Phase 2 spec.

**Produces:** `k18_fdt_validate(x0=blob, x1=bytes, x2=workspace) -> x0=status`. On success it fills the exact bounded node/property/reservation table defined in `phase2_fdt_abi.inc`; it performs no allocation, firmware calls, MMIO access, or writes to input. Freeze record widths, capacities, workspace size, and offsets before implementation and assert them in the guest driver.

- [x] Add deterministic host fixture builders and host expectation tests for the valid QEMU profile and invalid corpus in the spec; run red because the validator/runner interfaces are absent.
- [x] Add guest-driver tests for all record fields/counts, NUL string termination, parent/node relationships, and reservation results. Link against missing `k18_fdt_validate` and record expected link failure.
- [x] Implement validation of the 40-byte BE header, v17-compatible version fields, aligned/nonoverlapping reserve/structure/strings blocks, bounded reserve terminator, and checked arithmetic before reads.
- [x] Implement BEGIN_NODE/END_NODE/PROP/NOP/END parsing with max depth 32, 512 nodes, 4096 properties, 8192 tokens, and 256 KiB blob; validate name/padding/property/string ranges and all NUL terminators. Reject unknown tokens, duplicate security-relevant properties, malformed string lists, unbalanced trees, and invalid END placement.
- [x] Exercise QEMU root compatible, four-byte address cell counts 0–3 and size cell counts 0–2, identity bus ranges, device status, required PL011 candidate count, ≤32 virtio nodes, timer candidate, memory tuples, memreserve, and static reserved-memory syntax. Task 3 requires 1/2-cell widths before interpreting `reg` or `ranges` on a selected path.
- [x] Run `python3 -m unittest discover -s test -p 'test_fdt*.py' -v`, `python3 -m unittest discover -s test -p 'test_qemu_fdt.py' -v`, and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/fdt-test.json --out build/phase2/fdt`, then `python3 tools/qemu_fdt_smoke.py --efi build/phase2/fdt/BOOTAA64.EFI --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`. Require every valid/invalid fixture to match the expected result and layout. Record fixture coverage and actual QEMU DTB size/counts.
- [x] After the independent review passes, append parser coverage and QEMU results to the Task 2 report.
- [x] Commit only Task 2 source, test, and tool files after the approved review.

## Task 3: Resolve platform devices and validate FDT against the map

**Files:**
- Create `src/arm64/phase2_platform_abi.inc` (platform output record offsets; this task is sole owner)
- Create `src/arm64/platform_discover.S`
- Create `src/arm64/platform_test_kernel.S`
- Create `tools/qemu_platform_smoke.py`
- Create `test/test_qemu_platform.py`
- Create `tools/phase2-build/platform-test.json` (Task 3-only manifest)

**Consumes:** `phase2_fdt_abi.inc`, `k18_fdt_validate`, Task 1 descriptor evidence, Phase 1 boot-info/map.

**Produces:** `k18_platform_discover(x0=parsed_tree, x1=boot_info, x2=platform_out) -> x0=status`. Output holds one PL011 interval, up to 32 nonoverlapping virtio-MMIO intervals (record-only), optional timer node metadata, checked RAM cross-checks, and reservation ranges. No device access occurs here.

- [ ] Write host/guest tests first for no/duplicate/disabled PL011, malformed `reg`/interrupts, unsupported cells/nonidentity ranges, duplicate/overlapping virtio windows, `/memory` mismatch/overlap, unsupported dynamic reservations, and invalid page-rounded MMIO descriptor coverage.
- [ ] Implement unique enabled `arm,pl011` selection and require sufficient register length. Require each rounded range to be covered by contiguous EFI `MemoryMappedIO` descriptors and disjoint from every EFI RAM descriptor. Use Task 1's measured windows; never add a fallback that treats all non-RAM as MMIO.
- [ ] Parse up to 32 enabled `virtio,mmio` ranges, require the QEMU transport-window bound and valid interrupt property, reject duplicates/overlaps, and keep them unmapped/untouched. Record at most one `arm,armv8-timer` node.
- [ ] Cross-check `/memory` arithmetic/overlap without using it as allocatable authority; return static reservations only after Task 2's syntax checks. Missing FDT must fail Phase 2 initialization.
- [ ] Run `python3 -m unittest discover -s test -p 'test_qemu_platform.py' -v` and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/platform-test.json --out build/phase2/platform`, then `python3 tools/qemu_platform_smoke.py --efi build/phase2/platform/BOOTAA64.EFI --kernel build/phase2/platform/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`. Require guest discovery to match Task 1's independent QMP report.
- [ ] After the independent review passes, append discovery/map evidence to the Task 3 report, then commit only Task 3 source, test, and tool files.

## Task 4: Normalize usable memory and add the fixed page allocator

**Files:**
- Create `src/arm64/phase2_memory_abi.inc` (allocator/extent state offsets; this task is sole owner)
- Create `src/arm64/memory_init.S`
- Create `src/arm64/page_alloc.S`
- Create `src/arm64/memory_test_kernel.S`
- Create `tools/qemu_memory_smoke.py`
- Create `test/test_memory_map.py` and `test/test_qemu_memory.py`
- Create `tools/phase2-build/memory-test.json` (Task 4-only manifest)

**Consumes:** Phase 1 map in boot-info; Task 3 platform record/reservations.

**Produces:** `k18_memory_init(x0=boot_info, x1=platform_out, x2=memory_state) -> x0=status`; `k18_page_alloc(x0=page_count, x1=alignment_pages, x2=max_pa_exclusive) -> x0=base`, returning a zeroed page-aligned run or zero on failure. Allocations are monotonic and never freed. Memory state is fixed-capacity and documented only in `phase2_memory_abi.inc`; do not edit the parser/platform schema files.

- [ ] Add host fixture tests and guest test-table cases before implementation: unordered descriptors, invalid stride/version/bytes, zero pages, shift/end overflow, overlapping descriptors, exact conventional ranges, reservations, retained objects, max PA, extent-table exhaustion, and nonconventional types.
- [ ] Implement checked descriptor range normalization using firmware stride; reject malformed/overlapping ambiguous ranges. Add only `EFI_CONVENTIONAL_MEMORY` extents; subtract Phase 1 retained objects, FDT memreserve, and `/reserved-memory` intervals with overflow-safe splits. Reject extent-list exhaustion.
- [ ] Implement monotonic first-fit allocation with page-count/alignment/max-PA checks; zero every returned byte, never return reserved/retained pages, and do not expose free/reclaim APIs.
- [ ] Run `python3 -m unittest discover -s test -p 'test_memory*.py' -v`, `python3 -m unittest discover -s test -p 'test_qemu_memory.py' -v`, and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/memory-test.json --out build/phase2/memory`, then `python3 tools/qemu_memory_smoke.py --efi build/phase2/memory/BOOTAA64.EFI --kernel build/phase2/memory/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`. Compare host expected extents with guest report and QMP map bytes; prove exhaustion and exact zeroing. Re-run all Task 1–2 focused suites.
- [ ] After the independent review passes, append allocator evidence to the Task 4 report, then commit only Task 4 source, test, and tool files.

## Task 5: Build EL1 translation tables without enabling them

**Files:**
- Create `src/arm64/phase2_mmu_abi.inc` (TTBR0/TCR/MAIR output offsets; this task is sole owner)
- Create `src/arm64/mmu_tables.S`
- Modify `src/arm64/kernel.ld` only to export exact page-aligned segment boundary symbols if current map audit proves them insufficient
- Create `src/arm64/mmu_table_test_kernel.S`
- Create `tools/qemu_mmu_table_audit.py`
- Create `test/test_qemu_mmu_tables.py`
- Create `tools/phase2-build/mmu-tables-test.json` (Task 5-only manifest)

**Consumes:** Tasks 3–4, `phase2_fdt_abi.inc`, `phase2_platform_abi.inc`, `phase2_memory_abi.inc`, current kernel PT_LOADs, Task 1 descriptor proof.

**Produces:** `k18_mmu_build(x0=boot_info, x1=platform_out, x2=memory_state) -> x0=status`. It allocates/fills tables but leaves translation disabled. Output exposes TTBR0 physical address and chosen TCR/MAIR values through `phase2_mmu_abi.inc`; it does not extend the allocator-owned memory-state record.

- [ ] Add host table-decoder fixtures and guest assertions before implementation for invalid PARange, >39-bit VA, arithmetic wrap, unknown descriptors, unsupported attributes, duplicate aliases, misaligned roots, and any proposed W+X page.
- [ ] Read `ID_AA64MMFR0_EL1.PARange`; require at least 32 output-address bits and reject any input region above the supported width. Use 4 KiB granules, 39-bit TTBR0, normal WBWA/inner-shareable and Device-nGnRnE attributes, access flag on valid entries, EL0 disabled, and checked bitfield construction.
- [ ] Build an identity map for the kernel, normal RAM, vectors/fault record, current identity stack, boot-info, DTB, map, and page tables. Default RAM to RW/XN, then map loaded kernel RX/R/RW PT_LOAD pages exactly. Map boot-info/DTB/map RO/XN. Map only the FDT-approved PL011 aperture as Device/XN after Task 1/3 prove its complete rounded interval. Do not discover or map GIC ranges in Phase 2; no interrupt is enabled. Never map virtio in Phase 2.
- [ ] Construct page tables from allocator pages; reject W+X segments and any same-physical-page writable/executable alias. Keep firmware runtime/EFI code unmapped after handoff.
- [ ] Add QMP audit to read tables and compare every leaf mapping against expected physical range, type, permissions, and alias policy. Verify output from an independent host decoder matches the guest mapping summary. Do not enable MMU in this task.
- [ ] Run `python3 -m unittest discover -s test -p 'test_qemu_mmu_tables.py' -v` and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/mmu-tables-test.json --out build/phase2/tables`, then `python3 tools/qemu_mmu_table_audit.py --efi build/phase2/tables/BOOTAA64.EFI --kernel build/phase2/tables/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`. Require QMP leaf mappings and guest summary to agree exactly. Run EL1 and EL2 source-level builds; the MMU must remain off.
- [ ] After the independent review passes, append mapping/QMP evidence to the Task 5 report, then commit only Task 5 source, test, and tool files.

## Task 6: Enable MMU/cache regime and prove permissions/stack guards

**Files:**
- Create `src/arm64/mmu_enable.S`
- Modify `src/arm64/kernel_entry.S`
- Modify `src/arm64/exception_vectors.S`
- Create `src/arm64/kernel_mmu_test.S` (test-only permission/guard triggers)
- Create `tools/qemu_mmu_smoke.py`
- Create `test/test_qemu_mmu.py`
- Create `tools/phase2-build/mmu-test.json` (Task 6-only manifest)

**Consumes:** audited tables from Task 5 and validated memory/platform records from Tasks 2–3.

**Produces:** `k18_mmu_enable(x0=ttbr0_pa, x1=tcr_value, x2=mair_value, x3=kernel_stack_alias_top) -> noreturn` is entered by tail branch, never `BL`. Before the tail branch, the caller stores the exception-stack alias top in the mapped kernel-private runtime variable used by the vector handler. It installs the regime, switches SP to the caller-supplied guarded kernel-stack alias, and branches to `k18_mmu_enabled_continue` in the same identity-mapped code. It never returns through x30 and performs no old-stack access after SP changes. The continuation is the sole post-enable entry and follows the regular AAPCS64 kernel flow. It keeps DAIF masked, executes the required barriers/TLBI sequence, and enables SCTLR_EL1.M/C/I/WXN.

- [ ] Add tests first for expected mappings, RO data writes, NX data execute, text execute success, both stack guards, record preservation, early fault timeout, and test-trigger absence from product.
- [ ] Implement the precise `DSB SY`, MAIR/TCR/TTBR0 programming, `DSB`/TLBI/`DSB`/`ISB`, SCTLR enable and final ISB sequence. Verify instruction encodings and field values against the Arm guide referenced in the spec; do not use unchecked masks/shifts.
- [ ] Map the physical kernel and exception stacks at fixed high aliases in the 39-bit TTBR0 arena with at least one unmapped guard page on each side. Preserve temporary identity mappings through the switch; update the vector handler to use its private exception-stack alias. Keep boot-info v1 physical fields unchanged.
- [ ] Trigger writes to RX/R pages, execution from RW pages, and accesses to both guard regions only in a test ELF. Each must produce the expected terminal exception record and remain halted; ordinary text execution and normal diagnostic boot must pass.
- [ ] Run `python3 -m unittest discover -s test -p 'test_qemu_mmu.py' -v` and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/mmu-test.json --out build/phase2/mmu-test`, then `python3 tools/qemu_mmu_smoke.py --efi build/phase2/mmu-test/BOOTAA64.EFI --kernel build/phase2/mmu-test/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`. Require RO, NX, guard-fault records, silent halt, and normal boot. Re-read page tables through QMP after MMU enable and run both EL1/EL2 source levels.
- [ ] After the independent review passes, append permission/guard evidence to the Task 6 report, then commit only Task 6 source, test, and tool files.

## Task 7: Add polled timer access on EL1 and EL2 starts

**Files:**
- Create `src/arm64/clock.S`
- Modify `src/arm64/uefi_handoff.S` to allow EL1 physical counter access from EL2 using `CNTHCTL_EL2.EL1PCTEN` before ERET
- Modify `src/arm64/kernel_entry.S` to validate and expose the clock after safe platform init
- Create `src/arm64/clock_test_kernel.S` (test-only)
- Create `tools/qemu_clock_smoke.py`
- Create `test/test_qemu_clock.py`
- Create `tools/phase2-build/clock-test.json` (Task 7-only manifest)

**Consumes:** validated EL1 MMU state and platform record; Task 6 terminal fault path.

**Produces:** `k18_clock_frequency() -> x0=Hz` and `k18_clock_read() -> x0=counter ticks`. Frequency must be between 1 MHz and 10 GHz inclusive; reads are monotonic modulo 64-bit wrap for intervals below 2^63 ticks. No interrupt is enabled.

- [ ] Add host/guest tests first for zero frequency, trapped/inaccessible counter, counter regression, wrap-safe subtraction, and timeout-elapsed behavior; red before `clock.S` exists.
- [ ] Implement bounded register reads and `CNTHCTL_EL2.EL1PCTEN` permission setup. Keep the current normalized HCR EL2 state and test both firmware entry levels, including VHE-capable QEMU `max`.
- [ ] Use QEMU to prove frequency nonzero/bounded, monotonic reads across MMU enable, and elapsed deadlines. A trapped access or invalid frequency must fail platform init through the terminal fault path.
- [ ] Confirm no timer PPI is unmasked and no interrupt is enabled; update the report with the exact counter values and QEMU profile. Run `python3 -m unittest discover -s test -p 'test_qemu_clock.py' -v` and `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/clock-test.json --out build/phase2/clock`, then `python3 tools/qemu_clock_smoke.py --efi build/phase2/clock/BOOTAA64.EFI --kernel build/phase2/clock/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd` at EL1 and EL2.
- [ ] After the independent review passes, append timer/EL2 evidence to the Task 7 report, then commit only Task 7 source, test, and tool files.

## Task 8: Integrate Phase 2 build/CI and close the phase review

**Files:**
- Modify `tools/build_phase1.sh` or split a tracked `tools/build_phase2.sh` if clearer
- Modify `Makefile`, `tools/check_assembly_only.py`, related tests, `.github/workflows/ci.yml`
- Modify `docs/architecture.md`, `docs/roadmap.md`, `src/arm64/README.md`
- Create `.superpowers/sdd/2026-12-03-phase2/review.md` and implementation report

- [ ] Add deterministic production and test targets for FDT, map probe, allocator, table build, MMU fault tests, timer, EL1/EL2, and all retained Phase 1 regressions. Test variants remain absent from product object lists.
- [ ] Run clean build, assembly-response/map/COFF provenance checks, ELF/PE metadata checks, all host tests, full QEMU/AAVMF Phase 2 matrix, and repeated build-hash comparison.
- [ ] Update docs only after the runtime contract passes. State QEMU-only support, no DMA/virtio/network yet, and the exact MMIO descriptor requirement. Do not claim physical-board or generic UEFI support.
- [ ] Perform a fresh whole-scope review of Phase 1 + Phase 2. Review FDT hostile-input arithmetic, UEFI map ownership, allocator exclusions, page-table attributes/aliases, W^X, MMIO bounds, MMU transition safety, vector/fault behavior, timer traps, test false passes, and assembly-only provenance. Fix findings and rerun affected verification.
- [ ] Run `make clean && make phase2-check && make reproduce-check`; require host tests, all Phase 1 and Phase 2 QEMU cases, assembly-only checks, ELF/PE checks, and identical clean build hashes. Record hosted CI status separately from local verification.
- [ ] Mark Phase 2 complete only after clean whole-scope review. Then begin Phase 3 virtio/DMA design; do not enable the recorded virtio windows in Phase 2.
- [ ] Commit only Task 8 integration and documentation files after independent whole-scope review passes; keep the report and review register in the local SDD evidence folder.

## Parallelization notes

- Task 0 is serialized first because it creates the common local build harness and schema used by every task-specific test variant.
- After Task 0 review passes, Tasks 1 and 2 may run in parallel. They own disjoint source, fixture, manifest, and test files and write separate `task-1-report.md` / `task-2-report.md` reports. Neither may edit a shared progress file or another task's manifest. Task 3 starts only after both independent reviews pass.
- Tasks 3–7 are sequential. Their ABI include ownership is split by subsystem: Task 2 owns `phase2_fdt_abi.inc`, Task 3 owns `phase2_platform_abi.inc`, Task 4 owns `phase2_memory_abi.inc`, and Task 5 owns `phase2_mmu_abi.inc`. A later task that needs a prior ABI extension must request a schema change from that file's owner; the owner makes and reviews the change before the dependent task proceeds. No task silently edits another task's include.
- Task 8 begins after all subsystem reviews pass. It owns Make/CI/docs, aggregates per-task reports, and performs the phase-wide review; it sends any implementation finding back to the owning task.

## Phase-level acceptance gate

Phase 2 is complete only when QEMU/AAVMF demonstrably runs with MMU and caches enabled, mappings satisfy the approved RAM/MMIO/W^X/guard rules, guard/permission tests reach the terminal handler, and the polling counter works from EL1 after both EL1- and EL2-origin firmware handoffs. Device DMA, networking, TLS, HTTP, SMP, Secure Boot, physical-board support, and performance claims remain outside this phase.
