# Phase 2 Task 0 implementation report

## Scope

Added a manifest-driven builder supporting `efi-only`, `kernel-only`, and `efi-kernel`. Manifest source arrays are the sole compile inputs and retain their order in generated linker response files. The exact arrays are passed into the existing `check_assembly_only.py` provenance checks. Kernel ELF validation, EFI COFF machine/import checks, and per-kernel pin generation reuse existing repository tools. Input paths are repo-contained and output directories are restricted to children of `build/phase2/`.

Files added:

- `tools/build_phase2_variant.py`
- `tools/phase2-build/README.md`
- `test/test_phase2_build.py`
- this report

## Red/green and build evidence

The contract suite first ran with tests present and the builder absent. It failed because `tools/build_phase2_variant.py` could not be opened. After implementation, the focused suite passed:

```sh
python3 -m unittest discover -s test -p test_phase2_build.py -v
```

Result: 8 tests passed. Coverage includes each manifest kind, duplicate/out-of-repository/non-assembly inputs, manifest/output path escape, symlinked output rejection, missing-tool diagnostics, response/map parity, exact kernel pin digest, and reproducible artifacts.

As part of that suite, a minimal EFI/kernel assembly fixture was built twice into separate output directories. SHA-256 hashes matched for `BOOTAA64.EFI`, `KERNEL.ELF`, `BOOTAA64.rsp`, `KERNEL.rsp`, `BOOTAA64.map`, `kernel.map`, and `kernel_pin.inc`. The pin bytes were independently checked against SHA-256 of the produced kernel ELF.

The command used to run the suite in this environment was:

```sh
wsl -e bash -lc 'cd /mnt/c/Users/imattas/.codex/worktrees/k18-arm-port/k18-arm && python3 -m unittest discover -s test -p test_phase2_build.py -v'
```

Tool versions observed:

```text
Ubuntu clang version 21.1.8 (6ubuntu1)
Ubuntu LLD 21.1.8 (compatible with GNU linkers)
Ubuntu LLD 21.1.8
Ubuntu LLVM version 21.1.8 (llvm-readobj)
Ubuntu LLVM version 21.1.8 (llvm-readelf)
Python 3.14.4
```

The builder also records selected tool versions and command output under each build output directory. No product assembly, Makefile, or CI files were changed.
