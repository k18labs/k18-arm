# Phase 2 Task 4 implementation report

Status: **INDEPENDENT_REVIEW_APPROVED**. The source, host fixtures, build, and QEMU evidence passed independent review. This report records the final verification; no push has been made.

## Implementation

- Added `phase2_memory_abi.inc`, the sole definition of the fixed 20,544-byte memory state. It holds up to 512 normalized descriptors and 512 sorted extents. The descriptor and extent counters are adjacent `u32` fields at offsets 20 and 16; physical range fields are aligned `u64` values.
- Added handwritten AArch64 `k18_memory_init`. It checks the Phase 1 boot-info envelope, the successful Task 3 output ABI and reservation count, and the EFI map version, stride, byte count, and range. It bounds the map to 512 rows, validates every descriptor's page count and physical range, rejects any overlapping descriptors, and builds extents only from EFI type 7 (`EFI_CONVENTIONAL_MEMORY`). Adjacent conventional rows are coalesced.
- Excludes the boot-info object, EFI map, FDT, loaded kernel, kernel stack, exception stack, platform output record, allocator state, and every Task 3 reservation. Exclusions round outward to EFI pages and split extents with capacity checks. The function reports invalid inputs, overflow, overlapping descriptors, and capacity exhaustion with distinct status codes.
- Added handwritten AArch64 `k18_page_alloc`. It accepts a positive page count, power-of-two alignment in pages, and an exclusive maximum PA (zero means uncapped). It performs monotonic first-fit allocation, zeroes every returned byte before returning, removes consumed extents, and has no free/reclaim path.
- Added the memory test kernel, test-only manifest, QMP runner, and host reference tests. The guest exercises unordered and adjacent rows, a nonconventional row, reservation splitting, malformed descriptor version, extent-table exhaustion, aligned and capped allocation, exact 16 KiB zeroing, monotonic allocation, and exhaustion. The runner reads the result and EFI map/state through QMP and compares guest extents against the independent host calculation.

## Debugging and fixes

- Initial QEMU tracing found an alignment fault at ELF offset `0x1458`, the 64-bit write to the `u32` descriptor counter at offset 20. Changed the write to `str w26` and audited all memory-state counters and range fields.
- The subsequent guest case exposed the ABI overlap: a `u64` extent-count write at offset 16 also cleared the adjacent descriptor count at offset 20. Both counters are now accessed as `u32`; the guest verifies extent count 2 and descriptor count 3, while a host contract test checks the widths and offsets.
- QMP HMP queries with an explicit CPU index stalled on this QEMU build. The smoke runner now issues bounded HMP commands without that optional argument and derives the result pointer from the live `x20` register, then checks the reported state pointer against the linked ELF symbol.
- No temporary tracing, QMP diagnostic failure path, or serial allocator logging remains. The smoke runner retains only its normal bounded error details and RAM-result checks.

## Strict AAVMF profile limitation

The live pinned AAVMF handoff still reports `FDT_MISSING` (both FDT pointer and byte count are zero). The QEMU allocator guest therefore exercises initialization with bounded synthetic inputs and verifies the live firmware observation through the boot-info record. It does not claim live-map allocator activation for this AAVMF profile. No RAM-base DTB fallback, parser-limit change, or PL011/MMIO exception was added. Preserve the strict policy; leave the Task 4 plan checkbox pending until the platform acceptance limitation is resolved.

## Review fixes and final verification

Addressed the independent review findings before re-review:

- Initialization now accepts only the global memory-state buffer, and allocator entry requires a successfully initialized state. Caller-owned buffers are rejected without modification.
- Successful allocations consume lower extents and advance a monotonic end marker. Page zero is excluded so address zero remains an unambiguous failure sentinel.
- Expanded the assembly guest to 17 fixture assertions covering malformed descriptors, range and shift overflow, overlaps, retained-object collisions, exact range boundaries, reservations, nonconventional memory, maximum PA, extent capacity, zeroing, monotonicity, and full exhaustion.
- Updated the host reference to round exclusions outward, remove empty extents after subtraction, and compare QMP map bytes against independently encoded fixture bytes. Added checks that reject a same-length but incorrect map.
- Corrected the fixed memory-state size to **20,544 bytes**: 64-byte header + 512×16-byte extents + 512×24-byte descriptors.

Post-fix verification, run from WSL at the repository root:

- `python3 -m unittest discover -s test -p 'test_memory*.py' -v`: **12/12 passed**.
- `python3 -m unittest discover -s test -p 'test_qemu_memory.py' -v`: **6/6 passed**.
- `python3 tools/build_phase2_variant.py --manifest tools/phase2-build/memory-test.json --out build/phase2/memory`: **passed**.
- `python3 tools/qemu_memory_smoke.py --efi build/phase2/memory/BOOTAA64.EFI --kernel build/phase2/memory/KERNEL.ELF --qemu qemu-system-aarch64 --firmware-code /usr/share/AAVMF/AAVMF_CODE.fd --firmware-vars /usr/share/AAVMF/AAVMF_VARS.fd`: **passed**. Exact result: `QMP allocator result: PASS; fixtures=17; zeroed_bytes=16384; extents=[]; live_AAVMF=FDT_MISSING (strict checks retained)`.
- Task 1–2 regressions: `test_kernel_elf.py` **24/24**, `test_qemu_elf_validate.py` **10/10**, `test_qemu_handoff_reject.py` **7/7**, `test_qemu_stale_map.py` **7/7**, `test_fdt_fixtures.py` **3/3**, and `test_qemu_fdt.py` **4/4** passed.
- `git diff --check` and `git diff --cached --check`: **passed**. Git printed only line-ending conversion warnings for changed files.

Independent review approved this implementation. The Task 4 commit will contain only the memory ABI and assembly, memory guest, test manifest, host tests and QEMU runner, and this report. The live AAVMF limitation remains: strict boot-info checks see no FDT, and no fallback or firmware exception was introduced.
