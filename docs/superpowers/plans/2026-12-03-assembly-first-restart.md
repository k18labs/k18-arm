# K18 ARM Assembly-First Restart Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the current mixed C/assembly K18 ARM repo with a fresh-history, assembly-only AArch64 source project, starting with an independently boot-tested UEFI entry and kernel stub.

**Architecture:** Keep a verified archive and Git bundle of the current public/source state, then work on a fresh orphan history in this worktree. The first boot milestone is a freestanding AArch64 PE/COFF UEFI app whose entry and separately assembled kernel stub are hand-written assembly and whose QEMU output proves both ran. Follow-on plans split the full firmware, memory/device, network, crypto/TLS/HTTP, and SMP port into separately testable subsystem projects; host orchestration and tests may remain Python or shell.

**Tech Stack:** AArch64 GNU/LLVM assembly syntax in `.S`; LLVM integrated assembler and `lld-link`; Python 3 for QEMU smoke orchestration; QEMU `virt` + AAVMF/UEFI.

**Spec:** `docs/superpowers/specs/2026-12-03-assembly-first-restart-design.md`

## Global Constraints

- The shipped EFI application and kernel contain no C implementation.
- Use hand-written AArch64 assembly for runtime code; Python and shell may implement build, packaging, test, and deployment utilities.
- Preserve the full K18 final behavior target: UEFI, virtio-net MMIO, DHCP, IPv4/IPv6 TCP, TLS 1.3, static HTTP content, artifact authentication, and multicore TLS workers.
- Do not force the system payload under 18,000 bytes; full features take priority.
- Preserve fail-closed entropy, bounded parsing, W^X, artifact hash pinning, TLS secret wiping, and handshake/request/response deadlines as subsystems are ported.
- Do not describe QEMU as physical hardware or Secure Boot validation, and do not claim assembly alone guarantees speed, size, or security improvements.
- GitHub releases remain source-only and the project remains Apache-2.0.

## Review Focus

- A malformed or missing UEFI console/system-table pointer must fail safely without an invalid memory access.
- The assembly-to-assembly call must preserve the UEFI AArch64 ABI, including 16-byte stack alignment and caller/callee-saved register rules.
- The PE/COFF EFI binary must have the AArch64 machine type, EFI application subsystem, correct entry point, and no C runtime or unresolved imports.
- QEMU timeout, firmware failure, or missing marker must produce a failing smoke test rather than a false pass.
- The recovery bundle and source archive must be independently readable before any local history or public GitHub repo is replaced.

---

## Phase 1: Assembly-only bootable restart seed

### Task 1: Preserve current source and establish the clean history

**Files:**
- Create: verified recovery bundle and source archive outside this worktree (paths recorded in the progress ledger; never commit either artifact)
- Modify: Git refs only; no tracked source files

**Interfaces:**
- Consumes: current worktree at `739c291` and its `origin` remote.
- Produces: a readable Git bundle that lists all refs and a source archive that can be listed/extracted; a new orphan branch `asm-reset-bootstrap` with no parent commit.

- [ ] Record `git status --short`, `git rev-parse HEAD`, `git remote -v`, and `git worktree list --porcelain` in the progress ledger.
- [ ] Create a Git bundle with all local refs and an archive of the current committed tree in a task-specific backup directory outside this worktree.
- [ ] Verify the bundle with `git bundle verify` and `git bundle list-heads`; verify the source archive can be listed and its `src/` files are present.
- [ ] Create orphan branch `asm-reset-bootstrap`; confirm `git rev-list --parents -n 1 HEAD` shows no parent and record the original refs still exist in the bundle.

### Task 2: Build the UEFI assembly entry and kernel-call smoke image

**Files:**
- Create: `src/arm64/uefi_smoke.S`
- Create: `src/arm64/kernel_smoke.S`
- Create: `tools/qemu_asm_smoke.py`
- Create: `test/test_asm_smoke.py`
- Create: `Makefile`
- Create: `.gitignore`

**Interfaces:**
- `efi_main(image_handle, system_table) -> EFI_STATUS` is the PE/COFF EFI entry; it uses the UEFI AArch64 ABI and returns EFI_SUCCESS after the smoke sequence.
- `kernel_smoke(system_table, console_out) -> void` is a separately assembled internal AArch64 function called by `efi_main`; it returns to the EFI entry and uses only the supplied UEFI text-output protocol pointer.
- `make asm-smoke` produces `build/BOOTAA64.EFI`.
- `python3 tools/qemu_asm_smoke.py --efi build/BOOTAA64.EFI --qemu <path> --firmware-code <path> --firmware-vars <path>` creates a temporary FAT boot directory, boots it with QEMU/AAVMF, and succeeds only after observing all three exact markers: `K18 ARM assembly UEFI entry`, `K18 ARM assembly kernel stub`, and `K18 ARM EFI_SUCCESS`.

- [ ] Add `test_efi_image_has_arm64_efi_subsystem_and_entry` in `test/test_asm_smoke.py`; assert the generated PE machine, EFI application subsystem, nonzero entry RVA, and `efi_main` entry in the linker map.
- [ ] Add `test_efi_image_has_no_c_runtime_or_imports`; assert the link command uses `/nodefaultlib`, its map lists only the two `.S`-derived objects, and `llvm-readobj --coff-imports` reports no imported DLLs.
- [ ] Add `test_qemu_asm_smoke_requires_all_markers`; use a fake QEMU executable that emits no markers, each incomplete marker set, all three markers, or exits early, and assert only the complete marker set passes.
- [ ] Run `python3 -m unittest discover -s test -p test_asm_smoke.py -v` before implementation and confirm the tests fail because the assembly sources/target are absent. Use discovery in CI as well; importing `test.test_asm_smoke` is shadowed by Python 3.14's standard-library `test` package unless a package marker is added.
- [ ] Implement `efi_main` in `src/arm64/uefi_smoke.S`: validate the SystemTable and ConsoleOut pointers, emit the first UTF-16 marker through `OutputString`, call `kernel_smoke`, emit `K18 ARM EFI_SUCCESS` only after the stub returns, and return EFI_SUCCESS; return EFI_LOAD_ERROR for null required pointers.
- [ ] Implement `kernel_smoke` in `src/arm64/kernel_smoke.S`: preserve ABI-required registers, keep stack 16-byte aligned, emit the second UTF-16 marker, and return without relying on C symbols or runtime support.
- [ ] Add the default build target with assembly-only PE/COFF object rules using Clang's integrated assembler and `lld-link /machine:arm64 /subsystem:efi_application /entry:efi_main /nodefaultlib /timestamp:0 /map:build/BOOTAA64.map`; fail if either object is not AArch64 COFF.
- [ ] Implement the QEMU harness with bounded startup/output timeouts, temporary writable firmware vars, and a FAT directory boot device; report captured firmware output on failure.
- [ ] Run `python3 -m unittest discover -s test -p test_asm_smoke.py -v` and the QEMU smoke command on AAVMF; require both markers and EFI success.
- [ ] Run a clean rebuild and inspect PE/COFF machine/subsystem/entry/imports and the link map; require only the two assembly objects and no C object, runtime, or unresolved imports.
- [ ] Before adding seed files to the index, clear all entries inherited from `git switch --orphan` with `git rm -r --cached -- .`; confirm `git diff --cached --name-only` is empty and the old files remain only in the recovery archive/worktree.
- [ ] Stage only the six Task 2 files and inspect `git diff --cached --name-only`; it must list only the two `.S` sources, the smoke harness and test, `Makefile`, and `.gitignore` before committing.
- [ ] Commit the bootable assembly seed and smoke tests as `feat: add assembly-only ARM UEFI boot seed`.

### Task 3: Populate the fresh tree and document the assembly-only seed

**Files:**
- Modify: `Makefile`, `.gitignore`
- Create: `LICENSE` (restored from the verified old source archive), `README.md`, `CONTRIBUTING.md`, `docs/architecture.md`, `SECURITY.md`, `.github/workflows/ci.yml`, `src/arm64/README.md`, `docs/roadmap.md`
- Create: `tools/check_assembly_only.py`, `test/test_assembly_only.py`

**Interfaces:**
- Default build and CI build the same assembly-only boot smoke artifact.
- `docs/roadmap.md` identifies the next separately planned subsystem milestones: firmware handoff/exceptions; memory/MMU/FDT/timer; virtio/DMA/network; assembly crypto and TLS/HTTP; SMP and release validation.

- [ ] Add a repository check that fails when any product link input is not generated from an explicitly listed `.S` source; test the check against the build map and verify an injected unlisted object is rejected.
- [ ] Generate `build/BOOTAA64.rsp` from the explicit object list derived from `ASM_SOURCES`, and make `lld-link` consume only that response file for product objects. Implement `python3 tools/check_assembly_only.py --response-file build/BOOTAA64.rsp --map build/BOOTAA64.map --source src/arm64/uefi_smoke.S --source src/arm64/kernel_smoke.S`; validate every response-file object path against the `.S` source allowlist and retain the map check as a second check of linked origins. Reject duplicate basenames and unlisted objects.
- [ ] Add `test_check_assembly_only_rejects_unlisted_object_without_map_symbol` in `test/test_assembly_only.py`; add `extra.obj` to a fixture response file while leaving it absent from the map, and assert nonzero exit with a diagnostic naming `extra.obj`.
- [ ] Restore the Apache-2.0 license text from the verified archive and compare it byte-for-byte with the original license.
- [ ] Restore `.gitignore` exclusions `/cert/`, `SITE.BIN`, and `IDENTITY.BIN` so generated site and private identity inputs do not enter ordinary commits.
- [ ] Bring forward only non-runtime host tools or reference vectors that the README, tests, or later subsystem plans explicitly use; leave all C implementation files, C test binaries, and prior mixed-language objects out of the fresh tree.
- [ ] Remove the remaining legacy files from this active worktree using an explicit file list from committed tree `739c291`; preserve the Task 2 seed, all new Task 3 files, and approved `docs/superpowers/` design/plan documents. Resolve and validate each removal path stays under this worktree, delete individual files only, and leave the Desktop worktree untouched.
- [ ] Write `README.md` and `docs/architecture.md` to state that this is an assembly-first restart, the current executable is a UEFI/kernel-call smoke seed, and the full-feature subsystem work remains in the roadmap.
- [ ] Rewrite CI to use the Ubuntu Snapshot service at `20261203T164701Z` with exact package pins `clang-21/lld-21/llvm-21=1:21.1.8-6ubuntu1`, `qemu-system-arm=1:10.2.1+ds-1ubuntu3.3`, and `qemu-efi-aarch64=2025.11-3ubuntu7.4`; install from that dated archive snapshot and run the assembly build, `make check-assembly-only`, binary inspection, host smoke-harness tests, and QEMU boot smoke.
- [ ] Configure host tests with `python3 -m unittest discover -s test -p 'test_*.py' -v`; the local `test/` directory has no `__init__.py` and must not be imported as a package.
- [ ] Run the full documented clean-checkout commands; require deterministic EFI artifact hashes across two clean builds and a successful QEMU check of all three markers.
- [ ] Commit the clean source tree as `chore: restart K18 ARM as assembly-only source`.

### Task 4: Reset the public GitHub repository to the verified restart seed

**Files:**
- External side effect: keep the existing public `k18labs/k18-arm` repository and rewrite only its Git refs/metadata using the authenticated `gh`/Git credentials. Set description to `K18 ARM64 restart with a hand-written AArch64 UEFI assembly boot seed and a roadmap to full K18 parity.` Set topics to `aarch64`, `arm64`, `assembly`, and `uefi`; retain the repository's Apache-2.0 setting.
- Push: force-update remote `main` from the parentless `asm-reset-bootstrap` history using `--force-with-lease` against the expected old SHA `739c2918c3efe3a206bc36fa8770dc0a9734599d`. Delete the old `v0.1.0` preview release/tag. Create no new release tag until a release-ready feature milestone exists.

**Interfaces:**
- The public `main` must point to the new assembly-only history and contain the verified QEMU boot seed; the local recovery bundle remains available until the online repository is checked.

- [ ] Confirm the local bundle and archive still verify and that the current `asm-reset-bootstrap` tree builds and boots successfully.
- [ ] Keep the GitHub repository object and metadata; set the assembly-seed description/topics and confirm its Apache-2.0 license before rewriting refs.
- [ ] Force-update `main` with `--force-with-lease` only if its remote SHA is still `739c2918c3efe3a206bc36fa8770dc0a9734599d`; push `asm-reset-bootstrap` without following local tags and verify the new remote commit has no parent from the old history.
- [ ] Delete the old `v0.1.0` GitHub preview release and remote tag; confirm no old release tags remain.
- [ ] Verify GitHub still shows the same public repository, Apache-2.0, source-only, and on the new `main`; confirm the old release tag is absent and the README/topics match the assembly seed.
- [ ] Watch the new `main` GitHub Actions run and require the pinned-toolchain QEMU workflow to pass; if hosted CI fails, fix the failure and push the reviewed fix before declaring the restart complete.
- [ ] Keep the recovery bundle/archive until remote metadata, source tree, and hosted CI all verify successfully.

## Follow-on subsystem plans

Do not attempt the complete K18 feature set as one unreviewable translation task. Before each phase, write a focused subsystem design and implementation plan against this spec, then execute with a fresh implementer and independent reviewer per task:

1. Firmware handoff, exception vectors, and diagnostics: UEFI memory map, ExitBootServices retry rules, kernel entry ABI, terminal-fault reporting.
2. Memory and platform: FDT parsing, fixed allocator, W^X page tables, timers, MMIO discovery, DMA ownership.
3. Network device and protocols: virtio-net MMIO queues, DHCP, ARP, IPv4/IPv6, TCP, checksums, bounded buffers and timeout behavior.
4. Crypto and service protocols: RNDR/DRBG, SHA-256/HMAC/HKDF, X25519, P-256, AES-GCM, TLS 1.3, HTTP/site streaming, artifact authentication.
5. SMP and release readiness: PSCI startup, worker queues, ownership/stress checks, clean-build CI, hardware validation and source release docs.

Each follow-on design must specify concrete assembly interfaces, structure offsets, register/stack ownership, test vectors or QEMU outcomes, and the security invariants for that subsystem before implementation begins. Full behavior parity is not claimed by the boot seed.
