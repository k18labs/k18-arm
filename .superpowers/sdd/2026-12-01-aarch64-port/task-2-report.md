# Task 2 implementation report

## Status

Implemented the FDT parser, UEFI memory-range allocator, architected timer, exception vectors, and AArch64 page-table setup in the standalone `k18-arm` repository. A clean QEMU run now verifies the timer, W^X mappings, synchronous BRK exception reporting, and boot marker. Task 2 is ready for independent review; Tasks 3–8 remain for the overall ARM port.

## Commit

`3b569b6` (`Implement ARM platform memory and protections`).

## Changes

- Added a bounded FDT parser for RAM, PL011, CPU and virtio-mmio nodes. It validates headers, reservation entries, token/property/string bounds, supports string-list compatibles and defers `ranges` tuple checks until node completion because DT property order is not fixed. It handles unrelated PCI nodes with three address cells while rejecting unsupported geometry on relevant nodes.
- Added a bounded allocator from conventional and boot-service UEFI descriptors, carving out the live map, FDT, kernel, site and identity allocations. LoaderCode/LoaderData are reserved. The allocator has a 256-range cap to cover the QEMU UEFI map (78 descriptors).
- Added `CNTVCT_EL0`/`CNTFRQ_EL0` reads and millisecond deadline conversion.
- Added EL2-to-EL1 handoff setup, aligned exception vectors and fail-stop UART reporting.
- Added identity page tables with Device MMIO mappings, read-only/non-executable site, identity, FDT and UEFI map, plus RX text, R/NX rodata and RW/NX data. It constructs block mappings for RAM and splits only sections needing page-level permissions.
- Fixed a PIE linker-symbol address error found in QEMU: linker symbols are already runtime relocated, so adding `kernel_base` again mapped text at the wrong address. The new pre-enable mapping checks cover text, rodata, data, handoff objects, UART, and the MMU/caller code.
- Added W^X ELF layout checks, FDT fixtures, and QEMU smoke expectations for W^X, a controlled BRK exception and the boot marker.
- Added a deterministic `llvm-strip` step retaining the two symbols required by existing ABI tests. System payload is 17,767 bytes including the identity fixture, below the 18,000-byte limit.

## Verification

Passed:

- `make clean all test qemu-check size-check` — clean cross build, FDT tests, all 7 Python tests, QEMU smoke and strict payload check all passed.
- Host parsing of a QEMU-generated `virt` DTB — valid; RAM=1 range, 32 virtio-mmio candidates, UART `0x09000000`, CPU count=1.
- QEMU emitted the required ordered markers: `K18 ARM timer verified`, `K18 ARM W^X map verified`, `K18 ARM exception handled`, and `K18 ARM boot`.
- Payload measured 17,767 bytes (kernel 17,744 + identity fixture 23), below the 18,000-byte limit.

## Known limits

- The FDT parser validates `ranges` tuple geometry but does not translate arbitrary child-bus addresses. The current reference QEMU nodes are identity-mapped; broader hardware support needs bus-range translation before using nested MMIO devices.
- The allocator has a fixed cap of 256 free ranges and 14 split fragments per input descriptor; exceeding either fails closed.
- The 12 KiB boot stack is an intermediate size choice made to keep the image within budget. Reassess stack headroom when the full protocol and crypto tasks land.

## Review fix round 1/5

Addressed the independent review findings for allocator ownership, FDT bounds and discovery, fault recovery, W^X checks, and timer conversion.

- The allocator now excludes UEFI LoaderCode and LoaderData entirely, along with the live boot-info object and the existing map/FDT/kernel/site/identity buffers. A host fixture checks that pages from loader ranges and live handoff allocations are never returned, while BootServicesData remains reclaimable.
- FDT parsing now zeroes the result before every possible failure, rejects overlapping/out-of-header structure, strings, and reservation-map regions, requires the reservation map terminator to stay in its own block, and requires `FDT_END` to end the declared structure. It checks availability, handles every supported `reg` tuple, and rejects nonidentity mappings for relevant descendants because translation is not implemented. Fixtures cover these cases, including a status-absent enabled device and disabled devices.
- Only the exact self-test BRK instruction and immediate may resume. A distinct test kernel executes another BRK and must emit ESR/ELR/FAR terminal-fault details before the QEMU smoke test exits.
- The ELF W^X test now catches both compact `RWE` and split `R W E` flag spellings. Runtime verification checks virtio MMIO endpoints and every page-table page for the expected Device or normal RW/NX attributes.
- Millisecond conversion uses quotient/remainder arithmetic with overflow checks; the 1000 ms boot check now requires an exact `CNTFRQ_EL0` tick count. Host tests compare edge cases against a 128-bit reference.
- To keep the complete ELF under the existing payload limit, the linker now uses `-z max-page-size=1` for file-offset alignment while the linker script keeps RX, R/NX, and RW/NX virtual sections on distinct 4 KiB pages. The UEFI loader permits this smaller `p_align`, and its segment checks plus QEMU boot verify the layout. LTO is enabled for the kernel objects.

### Verification for this round

Passed on 2026-12-01:

- `make clean all test` — clean AArch64 EFI/kernel build; FDT host fixture; allocator host fixture; timer host fixture; all 8 discovered Python tests. The FDT test printed `FDT bounds, availability, translation, and multi-range tests passed`; allocator printed `allocator excludes loader and live handoff pages`; timer printed `timer deadline conversion tests passed`.
- `make qemu-check size-check` — regular QEMU path emitted, in order, `K18 ARM timer verified`, `K18 ARM W^X map verified`, `K18 ARM exception handled`, `K18 ARM boot`. The terminal-fault QEMU variant emitted `K18 ARM terminal fault ESR=00000000f2000019 ELR=000000004ea573b4 FAR=0000000000000000` after timer and W^X verification, then exited successfully.
- Strict size check passed: normal payload 14,783 bytes (kernel 14,760 + identity 23); terminal-fault fixture payload 14,751 bytes. Limit remains strictly below 18,000 bytes.
- `git diff --check` passed.

### Review notes and remaining limits

- Generic nonidentity bus ranges are intentionally rejected for relevant RAM/MMIO/CPU nodes; the parser does not yet implement arbitrary bus translation.
- The allocator conservatively leaves all LoaderCode/LoaderData reserved until a future owner-aware reclamation design exists.
- This report covers only Task 2 and this review-fix round; Tasks 3–8 and the independent scoped re-review remain outstanding.

## Review fix round 2/5

Addressed the scoped re-review findings for the allocator fixture, FDT parent path validation, and terminal-fault observation.

- The allocator fixture now places `boot_info` on page one, the memory map on page two, and a reclaimable safe page on page three. It asserts the safe page is allocated and that neither live page nor LoaderCode/LoaderData pages are reused. This fails if the boot-info carve-out is removed.
- FDT availability now propagates through every ancestor. Non-root MMIO/RAM descendants require a parent `ranges` property; nonidentity mappings fail closed. Explicit identity mappings support different child/parent address-cell widths and are accepted only if each complete `reg` tuple fits inside an identity window. Explicit empty `ranges` retains the Device Tree identity semantics. CPU IDs under `/cpus` remain exempt from bus-address mapping checks.
- Fixtures cover a disabled ancestor, missing ranges, nonidentity ranges, a valid in-window identity mapping, and an out-of-window register. The disabled-ancestor case parses successfully while publishing no descendant device.
- The terminal-fault image emits `K18 ARM terminal fault continued` immediately after its test BRK if execution resumes. The QEMU harness rejects that marker, requires the terminal ESR/ELR/FAR report, and requires QEMU to remain alive without further output for 1.5 seconds before ending the observation run. An early QEMU exit also fails.

### Verification for round 2

Passed on 2026-12-01:

- `python3 -m py_compile tools/qemu-smoke.py` — passed.
- `make clean all test qemu-check size-check` — clean EFI and kernel build; FDT, allocator and timer host fixtures passed; all 8 Python tests passed; normal and terminal-fault QEMU paths passed; strict payload check passed.
- FDT fixture output: `FDT bounds, availability, translation, and multi-range tests passed` (including the new parent/range cases).
- Allocator fixture output: `allocator excludes separate loader and live handoff pages`.
- Normal QEMU emitted `K18 ARM timer verified`, `K18 ARM W^X map verified`, `K18 ARM exception handled`, and `K18 ARM boot` in order.
- Terminal-fault QEMU emitted `K18 ARM terminal fault ESR=00000000f2000019 ELR=000000004ea575a4 FAR=0000000000000000`; the harness observed no continuation marker and QEMU remained running for the full 1.5-second observation window.
- Strict size output: normal payload 15,295 bytes (kernel 15,272 + identity 23); terminal-fault payload 15,311 bytes (kernel 15,288 + identity 23). Both remain strictly below 18,000 bytes.
- `git diff --check` — passed.

Tasks 3–8 and the independent scoped re-review remain outstanding; this round does not mark Task 2 complete.

## Review fix round 3/5

Addressed the scoped re-review findings for ancestor range containment and repeated terminal-fault reports.

- Each parsed node now retains a pointer to its parent stack node for the duration of parsing. For each published RAM/MMIO `reg` tuple, the parser walks from the direct parent through every non-root ancestor and requires that ancestor to declare a supported identity `ranges` mapping that contains the complete tuple. A target cannot pass by fitting only its innermost bus window.
- Added a two-level nested-bus fixture: the valid case has identity windows at both levels containing the target; a second case excludes the target from the outer window and must fail parsing.
- Terminal-fault observation now rejects any serial output after the first report, including a second ESR/ELR/FAR report, as well as the explicit continuation marker. A fake-QEMU regression prints a valid report, then repeats it while staying alive; the smoke harness returns failure with `repeated terminal-fault report during halt observation`.

### Verification for round 3

Passed on 2026-12-01:

- Focused nested FDT fixture: `make build/test_fdt && build/test_fdt` — passed with `FDT bounds, availability, translation, and multi-range tests passed`, including valid two-level identity windows and an outer-window exclusion.
- Focused terminal harness fixture: `python3 -m unittest discover -s test -p test_qemu_smoke.py -v` — passed; the fake QEMU duplicate-report case was rejected as expected.
- `python3 -m py_compile tools/qemu-smoke.py test/test_qemu_smoke.py` — passed.
- `make clean all test qemu-check size-check` — clean build, host fixtures, all 9 Python tests, normal QEMU boot, terminal-fault QEMU observation, and payload size gate passed.
- Normal QEMU emitted the ordered timer, W^X, handled exception, and boot markers. Terminal-fault QEMU emitted `K18 ARM terminal fault ESR=00000000f2000019 ELR=000000004ea575ac FAR=0000000000000000`; there was no subsequent serial output and the process stayed alive throughout the 1.5-second observation.
- Payload: normal 15,311 bytes (kernel 15,288 + identity 23); terminal-fault 15,327 bytes (kernel 15,304 + identity 23). Both are strictly below 18,000 bytes.
- `git diff --check` — passed.

Task 2 remains subject to independent re-review; Tasks 3–8 remain outstanding.

## Review fix round 4/5

The QEMU runner now identifies the first complete fault report by its line ending and three sixteen-digit register values. It checks the ordered timer and W^X markers before that report. Every subsequent byte passes through the halt-observation check, including bytes received alongside the first report and bytes queued when the observation deadline expires.

The fake QEMU writes each coalesced fixture to the pipe with a single `os.write`. One fixture adds the handler's continuation message and one adds an ordinary line. The previous regression also sends a second report in a later write.

### Verification for round 4

- Before the runner fix, `python3 -m unittest discover -s test -p test_qemu_smoke.py -v` reported `FAILED (failures=2)`. Each coalesced case failed with `AssertionError: 0 == 0` because the runner returned success. The delayed repeated-report case passed.
- After the runner fix, the same command reported `Ran 3 tests in 0.344s` and `OK`.
- `make clean all test qemu-check size-check` exited 0. The host fixture output was `FDT bounds, availability, translation, and multi-range tests passed`, `allocator excludes separate loader and live handoff pages`, and `timer deadline conversion tests passed`. Python reported `Ran 11 tests in 1.434s` and `OK`.
- The normal QEMU run emitted `K18 ARM timer verified`, `K18 ARM W^X map verified`, `K18 ARM exception handled`, and `K18 ARM boot` in order. The fault image emitted the first two markers followed by `K18 ARM terminal fault ESR=00000000f2000019 ELR=000000004ea575ac FAR=0000000000000000`. QEMU stayed alive with a quiet serial pipe through the 1.5-second observation.
- The normal image measured `System payload 15311 bytes (kernel 15288, identity 23)`. The fault image measured `System payload 15327 bytes (kernel 15304, identity 23)`.
