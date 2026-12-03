# Phase 1: Firmware Handoff and Exceptions Plan

> **Execution handoff:** Keep the tasks assembly-only for shipped code. Host builders,
> fixture generators, and QEMU orchestration may be Python/shell. Use fresh review after
> each independent subsystem task and a final whole-change review.

**Goal:** Replace the current UEFI-to-linked-stub return with a bounded UEFI-to-ELF
handoff, a documented boot ABI, early QEMU diagnostics, and terminal exception records.

**Architecture:** The AArch64 UEFI application reads raw `KERNEL.ELF` through its boot
volume Simple File System protocol, verifies its assembly SHA-256 digest against a
build-generated pin, validates a restricted relocation-free ELF64 AArch64 PIE, copies
its load segments into UEFI-allocated pages, preserves a bounded map/FDT and private
stacks, and calls `ExitBootServices` with a fresh key. The loader records UEFI source EL,
then configures current-level ELR/SPSR and executes ERET directly to the ELF entry at EL1h.
It cleans retained ranges and disables translation/caches for the QEMU-only diagnostic
stage. Host Python builds and checks artifacts. The Phase 1 acceptance gate advances the
full K18 ARM roadmap to FDT, memory, MMU and platform work.

**Spec:** `docs/superpowers/specs/2026-12-03-firmware-handoff-design.md`

## Shared constraints and review focus

- All kernel and EFI product objects must come from explicitly allowed `.S` sources.
- The loader records source EL, configures current-level ELR_ELx/SPSR_ELx, and ERETs
  directly to ELF entry at EL1h. At first kernel instruction x0=boot_info, x1-x29=0,
  x30=EFI-image return trap, and SP is 16-byte aligned; see boot ABI v1.
- Before ERET, clean EFI image, kernel span, valid map bytes, boot_info, FDT, and both
  stacks to PoC; disable active-EL SCTLR.M/C/I and clear HCR_EL2.VM on EL2 with barriers.
  Phase 1 is QEMU-only MMU-off diagnostics: flat addresses, Device-nGnRnE data, aligned
  scalar operations only, no atomics, and no performance/W^X claim. Phase 2 owns page
  tables, cacheability, MMIO attributes, and W^X.
- Hash the complete raw kernel file before ELF parsing or execution, comparing all 32
  digest bytes to a build-generated pin embedded in the EFI image. This links the kernel
  to a trusted EFI image; it is not a Secure Boot claim.
- Before the first ExitBootServices attempt, close open file/root handles and free every
  temporary allocation on error. After the first attempt, never run cleanup/free, print
  through firmware, or return to EFI.
- ELF is `ET_DYN`, AArch64 ELF64 little-endian; no interpreter, TLS, or dynamic
  relocations. Enforce the exact size, range, alignment, segment, and W^X constraints in
  the design before any copy or entry transfer.
- Memory-map buffer growth is bounded to 1 MiB; map capacity growth is bounded to five
  operations. ExitBootServices is bounded to one initial attempt and four stale-key
  retries. Only `EFI_INVALID_PARAMETER` retries. Never call unrelated Boot Services
  between a successful `GetMemoryMap` and its `ExitBootServices`; after the first exit
  attempt, only `GetMemoryMap`, required map buffer allocations, and exit retries are
  permitted. The EFI loader performs no UART MMIO, UEFI console, cleanup, or EFI return.
- QEMU `virt` PL011 `0x09000000` is a named temporary platform profile only. Do not claim
  generic board support; later FDT/platform work replaces it with validated discovery.
- Keep interrupts masked. Exception vectors are terminal in this phase, switch to the
  dedicated fault stack before stores, record state before output, use bounded UART
  polling, and halt without ERET.
- Review malformed ELF arithmetic, UEFI table offsets/statuses, stale-key partial
  shutdown, MMU-off EL transition, vector alignment/slot coverage, stack safety,
  W^X intent, and product object provenance.

## Builder-check rulings incorporated

- Loader ERETs directly to the ELF entry at EL1h. x0 is boot_info, x1-x29 are zero,
  x30 is the EFI-image physical return trap; entry tests inspect the initial registers.
- Before ERET, clean the EFI image, kernel span, valid map bytes, boot_info, copied FDT,
  and both stacks to PoC. Disable active-EL SCTLR.M/C/I and EL2 HCR.VM where applicable,
  with barriers. This is QEMU-only MMU-off diagnostics using flat addresses, Device-nGnRnE
  data access, aligned scalar operations, and no atomics/performance/W^X claims; Phase 2
  owns mappings, cacheability, MMIO attributes, and W^X.
- The pure assembly ELF validator is shared by the loader and a standalone test EFI
  application that QEMU can boot before the loader exists. Run positive and negative
  fixtures through the test application, then exercise a malformed loader input carrying
  a matching generated pin. Reuse the Task 0 host rules and parser tests.
- FDT must be unique. Prove readable-RAM descriptor coverage for its header before read,
  then for its complete bounded range before copy. A missing FDT is accepted only in the
  QEMU profile; any present invalid FDT fails pre-EBS and cleans up.
- Stale-key test builds publish writable EFI image RAM trace and halt-loop addresses via
  UEFI console before final map acquisition. QEMU host control reads the map keys and
  actual exit statuses. Recovery passes a genuine prior key once and reaches the kernel.
  Exhaustion records five real invalid returns and the host verifies the halt-loop PC.
- Fault record is 8-byte aligned and 48 bytes.

## Task sequence and file boundaries

Tasks 0–2 are complete at `03d4599`. Task 3 owns the assembly ELF validator and its
standalone EFI test application, fixtures, and runner. It consumes the Task 0 rules and
reuses the existing host fixtures. Task 4 consumes Tasks 1–3 and owns the UEFI loader,
linker script, minimum kernel entry, and loader tests. Task 5 extends that kernel entry
and owns vectors, diagnostics and fault tests. Task 6 owns Makefile and assembly-only
allowlist updates, CI, docs, and whole-scope review. Each pending task runs its own
verification and has an independent review before the next task starts. Task 6 wires
the independently testable applications into the common build and release workflow.

## Task 0: Confirm the relocation-free ELF toolchain contract

**Files:**
- Create: `tools/check_kernel_elf.py`
- Create: `test/test_kernel_elf.py`
- Scratch only: generate the minimal assembly probe and linker script under ignored `build/`; do not commit them as product sources.

**Interfaces:**
- Host checker: `check_kernel_elf(path, max_file_bytes=16*1024*1024, max_span_bytes=32*1024*1024) -> ElfLayout` validates the same restricted ELF envelope and reports a named failure.
- The host checker and Task 3 assembly validator require a 4-byte-aligned `e_entry`
  in file-backed executable `PT_LOAD` data.
- Task 0 probe is a temporary ignored `build/` artifact assembled/linked directly with pinned LLVM/LLD. Task 4 owns the committed `src/arm64/kernel.ld`. Task 6 owns production build and Makefile integration.

- [x] Add checker unit tests for valid minimal ET_DYN and bad class, endianness, machine,
  type, program-header sizing/count, overflows, out-of-range or misaligned entry, W+X,
  overlapping segments, forbidden program headers, nonzero relocation table, file-size
  limit, and image-span limit. Run
  `python3 -m unittest discover -s test -p test_kernel_elf.py -v` and confirm it fails
  because the checker/fixture API is absent.
- [x] Add the smallest hand-written assembly ELF fixture and linker invocation needed to
  inspect the pinned LLD output. Require `ET_DYN`, expected `PT_LOAD`s, no interpreter,
  no TLS, and no relocation records. If LLD output violates the approved restrictions,
  stop and update the design before implementing the firmware parser.
- [x] Implement the Python ELF checker from the design bounds, with checked arithmetic,
  deterministic errors, and no dependency on system `readelf` for parsing untrusted
  fixture bytes.
- [x] Run the checker tests and confirm each invalid fixture is rejected before loader
  code is written. Record exact LLD segment/section shape and any revised decision in the
  approved design before continuing. Remove scratch probe files with the build directory;
  no Makefile or committed product-source changes belong to Task 0.

## Task 1: Add assembly SHA-256 and deterministic kernel pins

**Files:**
- Create: `src/arm64/sha256.S`
- Create: `tools/mk_kernel_pin.py`
- Create: `test/test_kernel_pin.py`
- Create: `src/arm64/sha256_test.S` (known-answer test routine)
- Create: `src/arm64/sha256_test_efi.S` (standalone test-only EFI entry/wrapper)
- Create: `tools/qemu_sha256_smoke.py` (independent runner for the test EFI image)
- Create: `test/test_qemu_sha256.py` (runner contract tests)

**Interfaces:**
- `arm_sha256_digest`: x0 = 32-byte output, x1 = input pointer, x2 = input byte count;
  returns x0=0 on success or nonzero for invalid output/length overflow, uses no heap,
  preserves AAPCS64 callee-saved registers and stack alignment.
- `tools/mk_kernel_pin.py --kernel build/KERNEL.ELF --output build/kernel_pin.inc`
  emits exactly the 32 SHA-256 bytes as assembler data with no timestamp/path data.
- The EFI loader hashes the complete file before ELF parsing and constant-time compares
  it with `kernel_pin.inc`.

- [x] Add host tests for deterministic pin output, oversize rejection, and changed-file
  mismatch. Run `python3 -m unittest discover -s test -p test_kernel_pin.py -v` and
  confirm red because the generator/API is absent.
- [x] Add a standalone test-only EFI image from `sha256_test_efi.S`, `sha256_test.S`,
  and `sha256.S`; it runs without the Task 4 external-kernel loader. Add
  `tools/qemu_sha256_smoke.py` to stage and boot this EFI image directly on QEMU and require
  ordered KAT markers for empty input, `abc`, 55/56-byte padding, 64/65-byte block, and
  deterministic 128-byte multi-block input. Before implementation, confirm link/QEMU test
  failure because `arm_sha256_digest` is missing. Keep existing smoke runner and Makefile
  untouched until Task 6. The test-only EFI image is excluded from production output.
- [x] Implement SHA-256 entirely in hand-written AArch64 assembly with checked bit-length
  conversion, correct padding, no allocation, and no C/runtime calls. Keep it baseline
  AArch64 scalar assembly; do not require FEAT_SHA2 in this loader path.
- [x] Implement the deterministic host pin generator using standard-library SHA-256;
  reject empty/oversized files and atomically replace the generated include.
- [x] Link the standalone test EFI image from assembly only and make its runner emit
  success only after all vectors pass. Prove changing any expected digest byte fails.
  Task 6 adds the Makefile target.

## Task 2: Add the handoff ABI and QEMU test harness

**Files:**
- Create: `src/arm64/boot_abi.inc`
- Modify: `tools/qemu_asm_smoke.py`
- Modify: `test/test_asm_smoke.py`

**Interfaces:**
- Assembly constants in `boot_abi.inc`: `BOOT_INFO_SIZE=128`, field offsets as in the
  design table, `BOOT_INFO_MAGIC` bytes `K18BOOT1`, `INITIAL_EL_OFFSET=116`,
  `EXCEPTION_STACK_BASE_OFFSET=120`, `FAULT_RECORD_SIZE=48`, and record
  offsets as in the design.
- QEMU normal runner accepts explicit EFI and ELF paths, stages both in one FAT boot
  directory as `EFI/BOOT/BOOTAA64.EFI` and `KERNEL.ELF`, and requires ordered markers.

- [x] First add host harness tests named
  `test_handoff_requires_external_kernel_and_kernel_entry_markers`,
  `test_handoff_rejects_missing_or_reordered_kernel_marker`,
  `test_qemu_early_exit_timeout_and_output_limit_fail`, and
  `test_harness_stages_efi_and_kernel_names`. Use fake QEMU output/process modes; run
  `python3 -m unittest discover -s test -p test_asm_smoke.py -v` and record expected red
  failures because the harness still stages one image and expects the returning stub.
- [x] Replace the harness contract to require `K18 ARM UEFI entry`,
  `K18 ARM kernel SHA-256 pin verified`, `K18 ARM kernel ELF loaded`,
  `K18 ARM kernel entry v1`, and `K18 ARM diagnostic UART ready` in order. Reaching the
  kernel entry proves ExitBootServices succeeded; do not print between final GetMemoryMap
  and ExitBootServices to create a separate success marker. Strip terminal
  escapes, bound captured bytes, enforce start/output deadlines, report captured output
  on all failures, and terminate QEMU after markers or timeout.
- [x] Add host harness tests for exact ordered success markers, each missing marker,
  reordered markers, extra misleading near-match, QEMU early exit, output timeout,
  oversized serial output, and fault mode that emits a normal success marker.
- [x] Run only the harness unit tests and confirm they pass before runtime implementation;
  then confirm the normal QEMU target fails at the expected missing-kernel stage.

## Task 3: Implement and independently boot-test the assembly ELF validator

**Files:**
- Create: `src/arm64/elf_validate.S` (shared pure assembly validator)
- Create: `src/arm64/elf_validate_test.S` (assembly fixture driver and layout assertions)
- Create: `src/arm64/elf_validate_test_efi.S` (standalone assembly-only EFI entry and result output)
- Create: `tools/mk_elf_validate_fixtures.py` (deterministic fixture data/table under ignored `build/`)
- Create: `tools/qemu_elf_validate_smoke.py` (standalone EFI runner)
- Create: `test/test_qemu_elf_validate.py` (fixture-build and runner contract tests)

**Interfaces:**
- Consume the frozen Task 0 ELF rules in `tools/check_kernel_elf.py` and reuse fixture
  builders from `test/test_kernel_elf.py`. Run the existing host parser tests as written.
- `k18_elf_validate(x0=file_base, x1=file_bytes, x2=layout_out) -> x0=status` returns zero
  on success, nonzero on rejection and preserves AAPCS64 callee-saved registers. It uses
  no firmware, allocation or input writes. The 40-byte output layout is defined in the
  design and includes a file pointer to the program headers and a reserved zero field.
- The test EFI application calls this exact routine on embedded fixture bytes and emits
  `K18 ARM ELF validator PASS` only after all expected accepts, rejects and layouts
  match. A failed case emits `K18 ARM ELF validator FAIL` and identifies the case.
- `tools/qemu_elf_validate_smoke.py --efi … --firmware-code … --firmware-vars …`
  accepts optional `--qemu` and `--timeout`; it stages only the EFI application, using
  the standalone SHA KAT runner as the existing pattern.

- [x] Add the deterministic fixture builder and runner tests before the validator.
  Reuse Task 0 bytes and make the host checker verify expected fixture results and
  layouts. Cover valid minimal and discontiguous layouts, unsigned arithmetic/rounding,
  truncated and overflowed header/segment ranges, W+X, page overlap, alignment including
  all three misaligned `e_entry` positions, entry outside executable file data,
  forbidden program headers, empty versus nonempty relocation metadata, and the 16 MiB
  file/32 MiB span boundaries in the guest. Add runner tests for missing/failure/near-match
  markers, early process exit, timeout, and staged EFI contents with no external ELF.
- [x] Link the test driver and assembly EFI wrapper against the absent validator and
  confirm the link fails on `k18_elf_validate`. The driver checks every output field on
  accepted fixtures, including the program-header pointer and reserved zero.
- [x] Implement the bounded validator in `elf_validate.S`, matching the exact Task 0
  acceptance rules, including the 4-byte-aligned AArch64 entry rule and fixed production
  size limits. Confirm disassembly and PE map provenance show only assembly objects and no
  C or libc/compiler-runtime calls.
- [x] Run `python3 -m unittest discover -s test -p test_kernel_elf.py -v` and
  `python3 -m unittest discover -s test -p test_qemu_elf_validate.py -v`. Generate the
  include in ignored `build/`, assemble the three `.S` sources for
  `aarch64-unknown-windows`, and link a test-only EFI application with pinned `lld-link`
  and entry `efi_main`. Boot it directly with `tools/qemu_elf_validate_smoke.py` on
  QEMU/AAVMF and confirm the unique PASS marker. Alter one expected case and prove the
  real guest test fails. Keep the independent Task 3 review separate from loader work.

## Task 4: Implement the UEFI loader, bounded exit and minimal kernel handoff

**Files:**
- Create: `src/arm64/uefi_handoff.S` (new assembly EFI loader)
- Create: `src/arm64/kernel.ld` (production relocation-free PIC kernel linker script)
- Create: `src/arm64/kernel_entry.S` (minimum external ELF entry)
- Create: `src/arm64/pl011_diag.S` (bounded kernel-side UART helper)
- Create: `src/arm64/uefi_handoff_test.inc` (compile-time loader trace, stale-key modes and FDT fixtures)
- Create: `tools/qemu_stale_map_smoke.py` (QEMU-control trace and halt runner)
- Create: `test/test_qemu_stale_map.py` (trace decoding and QEMU-control runner contracts)
- Create: `tools/qemu_handoff_reject.py` (pre-exit rejection runner using the Task 2 harness)
- Create: `test/test_qemu_handoff_reject.py` (rejection runner contract tests)

**Interfaces:**
- Keep EFI symbol `efi_main(x0=image, x1=system_table) -> EFI_STATUS`; normal pre-exit
  errors print a bounded firmware-console diagnostic and return an EFI error.
- `kernel_entry` is the ELF entry. The loader configures ELR_ELx/SPSR_ELx and ERETs
  directly to it at EL1h. At its first instruction x0=`boot_info`, x1–x29=0, SP=kernel
  stack top, x30=`efi_return_trap` in the identity-mapped EFI image, and DAIF is masked.
- `arm_sha256_digest` and `kernel_pin.inc` are provided by Task 1. A digest mismatch
  terminates before ELF parsing or ExitBootServices.
- Consume the Task 2 boot ABI and harness, and Task 3 `k18_elf_validate`. Diagnostic
  output from the minimum kernel runs only after the post-exit ERET.
- UEFI helper entry labels local to the image: `find_kernel_file`, `load_kernel_elf`,
  `copy_fdt_header_bounded`, `acquire_final_memory_map`, and `exit_services_retry`.
- Transcribe EFI System Table and Boot Services slot offsets from UEFI 2.11 and
  independently check them against the specification.
- `tools/qemu_stale_map_smoke.py` accepts the Task 2 EFI/kernel/firmware arguments and
  `--mode recover-once|exhaustion`. It parses the single pre-exit `K18 ARM EBS trace`
  announcement and 528-byte trace layout defined in the design.
- `tools/qemu_handoff_reject.py` accepts the Task 2 EFI/kernel/firmware arguments and
  `--case tamper|invalid-elf|invalid-fdt`. It requires the exact final pre-exit rejection
  line for the case (`K18 ARM kernel SHA-256 pin mismatch`, `K18 ARM kernel ELF rejected`,
  or `K18 ARM FDT rejected`) after cleanup and checks the absence of kernel markers.
- `k18_pl011_write(x0=uart_base, x1=bytes, x2=byte_count) -> x0=status` uses the
  65,536-read TXFF bound, returns zero after complete output and nonzero on timeout.
  Kernel callers check the profile flag and UART base before calling it.

- [x] Before loader code, add tests for unequal/equal map keys, exact real-status
  sequences and attempt counts, wrong or missing halt PC, no kernel marker in recovery,
  forbidden kernel marker in exhaustion, malformed or out-of-range trace data, early
  QEMU exit, and timeout. Add rejection runner tests for the exact failure marker and
  forbidden kernel markers. Confirm red before implementing the runner interfaces.
- [x] Add `kernel.ld` and the minimal hand-written `kernel_entry.S` and `pl011_diag.S`.
  The entry checks its basic EL1 and boot-info/stack contract, emits Task 2's existing
  kernel entry and diagnostic UART markers when the named QEMU profile is selected,
  and then parks with DAIF masked. Build and inspect the exact relocation-free PIC ELF
  under ignored `build/` by invoking Clang/LLD directly. Task 5 installs vectors and
  adds the full first-instruction checks and fault behavior.
- [x] Implement entry-pointer validation, Loaded Image -> device handle -> Simple File
  System traversal, bounded file metadata/read, exact file-size checks, and a tracked
  resource ledger. On pre-exit errors close file then root handles, wipe digest and
  temporary metadata, and free every pool/page in reverse acquisition order exactly
  once. After the first ExitBootServices attempt, cleanup never runs. Treat every
  firmware status as an error unless explicitly handled.
- [x] Hash the complete file and constant-time compare with the embedded pin before ELF
  parsing. On mismatch print `K18 ARM kernel SHA-256 pin mismatch`, run pre-exit cleanup,
  return EFI_LOAD_ERROR, and do not call ExitBootServices.
- [x] Implement segment copy using the accepted layout from `k18_elf_validate` and
  bounded program-header loops. Keep copy addresses within the validated file/image
  ranges, allocate one contiguous span, and zero-fill `p_memsz - p_filesz`.
  Synchronize instruction cache after all copies using architected `CTR_EL0` line
  sizes and required barriers.
- [x] Require at most one FDT GUID. Use a bounded preliminary map to prove the 40-byte
  header lies in readable RAM before dereference; validate magic/totalsize (max 256 KiB),
  then prove full-range readable-RAM descriptor coverage without gaps before copy. Any
  duplicate, unreadable, out-of-range, malformed, or non-RAM DTB fails before EBS and
  cleans up. Absence is allowed only for QEMU with FDT_VALID clear; do not parse nodes.
- [x] Allocate and initialize boot info, the 64 KiB kernel stack and 4 KiB exception
  stack before final map acquisition. Fill all 128 boot-info bytes, including the
  exception-stack base at offset 120 and QEMU PL011 profile fields. Validate the exact map descriptor
  stride/revision/size rules from the design.
- [x] Implement map capacity growth to `max(required + 64 KiB, 2 * capacity)` from
  64 KiB, capped at 1 MiB and five growth operations, and fetch a fresh map after
  allocation. In production use the final map's exact key immediately with no service
  call in between. Retry only `EFI_INVALID_PARAMETER`, at most four times. After the
  first exit attempt, only map retrieval, required map buffer allocation and exit may
  call firmware. The loader performs no UART MMIO, console output, cleanup, or EFI return.
- [x] Add stale-key variants and writable EFI image RAM trace under a test-only build
  flag. Publish trace and halt addresses by UEFI console before final acquisition.
  Save map A's key, allocate a retained test page, acquire B, confirm A differs from B,
  and immediately pass A to real EBS with no intervening service call. Record every
  successful map retrieval, each returned and passed key, and actual exit status. In
  recover-once mode require real `EFI_INVALID_PARAMETER`, acquire a fresh map and pass
  its exact key, then verify the kernel enters. In exhaustion mode reuse A with each
  freshly acquired map for five real invalid returns, then mask DAIF and enter local
  WFE. Keep test flags and symbols out of production.
- [x] Attach QEMU control on a private Unix socket with
  `-qmp unix:<socket>,server=on,wait=off`. Negotiate `qmp_capabilities`. After the
  serial announcement, validate trace and halt addresses against the configured 256 MiB
  `virt` RAM range. Use QMP `stop`, confirm `query-status` is `paused`, and read exactly
  528 physical bytes with `human-monitor-command` and `command-line` set to
  `pmemsave <trace> 528 <private-dump-file>`. Sample the CPU 0 PC with
  `human-monitor-command` and `command-line` set to `info registers`. Resume with QMP
  `cont` between incomplete snapshots. Recovery requires the kernel marker and trace
  before teardown. Exhaustion requires five matching invalid records and a PC within
  the announced halt range after resuming and resampling, plus no kernel output. Bound
  monitor waits and serial capture and reap QEMU on every result. [QEMU monitor commands](https://www.qemu.org/docs/master/system/monitor.html), [QEMU Machine Protocol reference](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html)
- [x] On success, configure current-level ELR/SPSR for EL1h, x0=boot_info, x1-x29=0,
  x30=EFI-image return trap, aligned SP; clean retained ranges to PoC, disable active
  translation/caches and EL2 HCR.VM with barriers, then ERET directly to ELF entry.
- [x] Run the pre-exit QEMU rejection cases with the Task 2 harness conventions. Flip
  one ELF byte after generating a valid pin while retaining the original EFI image.
  Also use one malformed ELF from Task 3 with its own matching pin to prove rejection
  by the integrated assembly validator. Use test-only inputs to exercise the real FDT
  validation paths for absence, duplicate GUID, invalid or unreadable header, invalid
  total size, and a gap/non-RAM range. Check pre-exit cleanup and return on rejection,
  and no kernel marker or exit attempt. Confirm QEMU-profile absence can hand off.
- [x] Run the existing host ELF/harness tests, the two new runner contract suites,
  PE/COFF map inspection, and `llvm-readelf -h -l -r`. Build test and normal variants
  directly with pinned tools under `build/`, then run normal QEMU via
  `tools/qemu_asm_smoke.py`, both stale-key modes and the pre-exit rejection cases.
  Review the new loader and the end-to-end handoff separately before vector work.

## Task 5: Add entry-state checks, vectors, terminal record and diagnostics

**Files:**
- Create: `src/arm64/exception_vectors.S`
- Modify: `src/arm64/kernel_entry.S`
- Create: `src/arm64/kernel_fault_test.S`
- Create: `tools/qemu_fault_smoke.py`
- Create: `test/test_qemu_fault.py`

**Interfaces:**
- `kernel_entry`: first instruction is EL1h after loader ERET. Verify x1-x29=0,
  x0=boot_info, x30=EFI return trap, and aligned SP; then validate ABI, install
  `VBAR_EL1`, run the early UART diagnostic, and park.
- `k18_vectors`: 2048-byte-aligned, 16 entries at 128-byte boundaries; every entry
  branches through a slot-specific stub to terminal handler.
- `k18_fault_record`: 8-byte-aligned, 48-byte writable record with exact offsets and width in
  `boot_abi.inc`; values are snapshotted before UART output.
- Test kernel symbol `k18_test_fault`: executes `brk #0x18` only in fault-test ELF,
  after vectors are installed.

- [x] Add `test_fault_smoke_requires_record_fields_and_halt` and
  `test_fault_smoke_does_not_accept_normal_success` before vector implementation.
  Run the tests and confirm red because the fault ELF and runner are absent.
- [x] Verify first-instruction contract: CurrentEL is EL1h; x1-x29 are zero; x0 points
  to boot_info; x30 is EFI return trap; SP is aligned/in the kernel stack. Install
  VBAR_EL1 with ISB before faultable code. Loader performs the EL transition.
- [x] Implement the 16 vector slots and terminal handler. Mask DAIF, detect recursion,
  switch to the dedicated exception stack before stores, select ESR/ELR/FAR/SPSR for
  current EL, write the fixed record, and never ERET.
- [x] Reuse the bounded QEMU `virt` PL011 helper using the boot-info flag and base.
  Bound TXFF polls to 65,536 iterations per byte. On timeout skip remaining output and
  halt. Add the stable `K18 ARM terminal fault` record marker and fixed-width hex fields.
- [x] Add a separate test ELF that branches into `k18_test_fault` only after the normal
  vector-installed marker. Keep production ELF free of the test object/symbol.
- [x] Run the SHA known-answer QEMU test, normal handoff, kernel-tamper rejection and the
  fault QEMU test (checking record fields and
  continued halt), and a QEMU variant entering at EL1 if available. If AAVMF only
  exercises EL2 in the pinned setup, state that the EL1 branch is assembly/link checked
  but not emulator-observed.

## Task 6: Integrate build, tests and assembly-only checks; review the complete scope

**Files:**
- Modify: `Makefile`
- Modify: `tools/check_assembly_only.py`
- Modify: `test/test_assembly_only.py`
- Modify: `docs/architecture.md`
- Modify: `docs/roadmap.md`
- Modify: `src/arm64/README.md`
- Modify: `.github/workflows/ci.yml`
- Remove: `src/arm64/uefi_smoke.S`, `src/arm64/kernel_smoke.S` after replacing seed build references
- Create: `.superpowers/sdd/2026-12-03-firmware-handoff/review.md`

**Interfaces:**
- Document normal and terminal-fault markers; state Phase 1's QEMU-only UART profile,
  no-C product invariant, ELF restrictions, handoff ABI v1, and future FDT/MMU work.
- CI runs deterministic assembly build/checks, host harness/ELF/hash tests, PE/ELF
  checks, standalone assembly ELF validator and SHA KAT, normal QEMU handoff,
  kernel-tamper/malformed ELF/FDT rejection, both stale-map modes, and terminal faults.

- [ ] Add the `kernel-elf-check` Makefile target here, validating `build/KERNEL.ELF`,
  `llvm-readelf -h -l -r` metadata, entry symbol, no undefined symbols, and no `.dynamic`
  relocation entries. Add `elf-validator-check` and wire the loader, SHA KAT, both
  stale-map variants, pre-exit rejection and fault targets. Task 6 owns all Makefile
  integration and validates test-only artifacts stay separate from product output.
- [ ] Run `make clean all check-assembly-only kernel-elf-check elf-validator-check sha256-check qemu-check qemu-kernel-tamper-check qemu-handoff-reject-check qemu-stale-map-check qemu-fault-check`.
  Run `python3 -m unittest discover -s test -p 'test_*.py' -v`. Repeat the clean build
  and compare EFI/kernel image hashes.
- [ ] Independently review UEFI call-table offsets/status path and the no-other-service
  interval, ELF bounds/arithmetic, map capacity and retry state machine, boot-info
  offsets/register setup, loader ERET/MMU-off state, vectors, emergency stack and record stores.
- [ ] Independently inspect PE/COFF and ELF maps/disassembly; reject non-assembly link
  inputs, unresolved/undefined symbols, PLT/interpreter, C runtime, relocation table,
  segment W+X, or normal-build test-only symbols.
- [ ] Review host/QEMU tests for false-pass paths, test-mode flag separation, timeouts,
  output bounds, the association of real stale-key statuses with exact map keys and
  retry count, and the exhaustion PC evidence.
- [ ] Record each review item and its evidence in `.superpowers/sdd/2026-12-03-firmware-handoff/review.md`; fix findings and rerun affected verification.
- [ ] Update roadmap: Phase 1 done only after all acceptance criteria pass; next design is
  FDT parsing, allocator, page tables/W^X, MMIO discovery and timer. Keep networking,
  crypto/TLS/HTTP, and SMP as later milestones to preserve the full-K18 direction.

## Review/uncertainty gates

- Task 0 confirmed the pinned toolchain can produce the approved relocation-free
  `ET_DYN`. Task 4 checks the actual kernel output against the same contract.
- Verify QEMU transition: clean retained ranges to PoC, disable active-EL SCTLR.M/C/I
  and EL2 HCR.VM as specified, then ERET to EL1h without lower-EL mappings. Test the
  transition and RAM/PL011 access. This is QEMU-only MMU-off diagnostics; Phase 2 adds
  page tables, cacheability, MMIO attributes, and W^X.
- Confirm AAVMF/QEMU has the expected FDT config table and QEMU `virt` PL011 at
  `0x09000000`. The test profile may rely on these only because it is explicitly
  QEMU-only; physical-board support requires a later discovery phase.
- Verify that pinned AAVMF gives the real stale-key statuses, permits fresh map retrieval
  after a failed exit, and reaches the reported halt-loop PC in exhaustion. UEFI permits
  partial shutdown. A scripted host result can help diagnose firmware behavior. Real
  guest trace and PC evidence remain required for acceptance.
- The top-level restart spec records the completed in-place reset. This plan performs no
  Git-history rewrite, push, or deletion.
