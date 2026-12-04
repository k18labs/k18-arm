# Local Phase 2 image builder

`tools/build_phase2_variant.py` builds one assembly-only EFI image, one assembly-only kernel ELF, or a paired EFI/kernel test image from a JSON manifest. This is a local test/build tool; it does not change the Phase 1 product recipe, Make targets, or CI.

## Invocation

Run from the repository root:

```sh
python3 tools/build_phase2_variant.py \
  --manifest tools/phase2-build/<case>.json \
  --out build/phase2/<case>
```

The output must be a new or existing child directory of `build/phase2/`. The builder rejects output paths that resolve outside that directory, manifests outside the repository, and manifest input paths that are absolute or escape through `..` or symlinks. It rejects symlinked entries already inside the output directory. Source and include paths are repository-relative.

## Manifest contract

The root must be a JSON object. Unknown keys are rejected. `kind`, `efi_sources`, `kernel_sources`, `defines`, and `include_paths` are always required. Mode-specific entry names and `kernel_linker_script` may be omitted when unused; if present but unused, they should be `null`. For an unused `kernel_linker_script`, an empty string is also treated as unset.

| Key | Type | Rule |
| --- | --- | --- |
| `kind` | string | `efi-only`, `kernel-only`, or `efi-kernel` |
| `efi_sources` | array of strings | Existing, unique `.S` files; required and nonempty for EFI modes, otherwise `[]` |
| `kernel_sources` | array of strings | Existing, unique `.S` files; required and nonempty for kernel modes, otherwise `[]` |
| `efi_entry` | string or null | Valid symbol name for EFI modes; otherwise `null` |
| `kernel_entry` | string or null | Valid symbol name for kernel modes; otherwise `null` |
| `defines` | array of strings | `NAME` or `NAME=value`; each is passed as one `-D` compiler argument to both targets |
| `include_paths` | array of strings | Existing repository directories, passed to both target compilers |
| `kernel_linker_script` | string or null | Existing repository file for kernel modes; otherwise `null` |

Example paired test manifest:

```json
{
  "kind": "efi-kernel",
  "efi_sources": ["src/arm64/phase2_test_efi.S", "src/arm64/phase2_test.S"],
  "kernel_sources": ["src/arm64/phase2_test_kernel.S"],
  "efi_entry": "efi_main",
  "kernel_entry": "kernel_entry",
  "defines": ["K18_PHASE2_TEST=1"],
  "include_paths": ["src/arm64"],
  "kernel_linker_script": "src/arm64/kernel.ld"
}
```

Each source array is the sole ordered source list used to compile its objects and passed unchanged to its assembly provenance check. The response file contains exactly the corresponding object files, and the linker map is checked against that same object set. Basenames within each target's source array must be unique because they determine object names.

`efi-kernel` builds and validates `KERNEL.ELF` first, generates `kernel_pin.inc` from its exact bytes using `tools/mk_kernel_pin.py`, then compiles the EFI sources with the output directory on the include path. `efi-only` does not generate an external kernel pin. The kernel path runs `tools/check_assembly_only.py`, `tools/check_kernel_elf.py`, and an undefined-symbol check. The EFI path validates AArch64 COFF objects, runs the existing assembly/map provenance checker, and rejects EFI import tables. These checks reuse the Phase 1 validation tools.

## Outputs

Artifacts are confined to the requested output directory:

- `BOOTAA64.EFI`, `KERNEL.ELF` as selected by the mode
- `kernel_pin.inc` for `efi-kernel`
- `BOOTAA64.rsp`, `KERNEL.rsp` and `BOOTAA64.map`, `kernel.map`
- `kernel.readelf.txt`, `kernel.symbols.txt`, and `tool-versions.txt`
- the input copy `manifest.json` and individual `*.log` command/version logs

The EFI linker timestamp is fixed to zero. Compilers run without debug paths; link maps and response files use output-local object names. The tests build a minimal paired fixture twice into different output directories and compare hashes for EFI, ELF, pin, response files, and maps.

## Tools

The builder uses the repository's Phase 1 pinned AArch64 toolchain: Clang, `lld-link`, `ld.lld`, `llvm-readobj`, and `llvm-readelf` (currently LLVM/LLD 21.1.8). It also invokes Python 3 and the repository's existing checker and pin scripts. The selected tool versions and complete command lines are saved in the output. Tool executable names may be selected with `CLANG`, `LLD_LINK`, `LD_LLD`, `LLVM_READOBJ`, `LLVM_READELF`, and `PYTHON` environment variables, matching `tools/build_phase1.sh` conventions.

Focused contract suite:

```sh
python3 -m unittest discover -s test -p 'test_phase2_build.py' -v
```
