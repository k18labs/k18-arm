#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Build a manifest-selected AArch64 EFI image, kernel image, or pair."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
KINDS = {"efi-only", "kernel-only", "efi-kernel"}
ENTRY = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")
DEFINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_./:+-]*)?$")
OBJECT_STEM = re.compile(r"^[A-Za-z0-9_.-]+$")
PRODUCT_FORBIDDEN_SOURCE_NAMES = frozenset({"p256.S", "ecdsa_der.S"})
PRODUCT_TEST_SOURCE_NAME = re.compile(r"(^|[_.-])test([_.-]|$)", re.IGNORECASE)
HTTPS_PRODUCT_MANIFEST = ROOT / "build" / "phase2" / "https-local" / "https-product.json"


class BuildError(ValueError):
    pass


def inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def repo_path(value, label, *, must_exist=True):
    if not isinstance(value, str) or not value:
        raise BuildError(f"{label} must be a nonempty repository-relative path")
    supplied = Path(value)
    if supplied.is_absolute():
        raise BuildError(f"{label} must be repository-relative: {value}")
    resolved = (ROOT / supplied).resolve(strict=must_exist)
    if not inside(resolved, ROOT):
        raise BuildError(f"{label} escapes the repository: {value}")
    return resolved


def parse_manifest(manifest_path):
    manifest_path = Path(manifest_path).resolve(strict=True)
    if not inside(manifest_path, ROOT):
        raise BuildError("manifest must be inside the repository")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BuildError(f"cannot read manifest: {error}") from error
    if not isinstance(data, dict):
        raise BuildError("manifest root must be a JSON object")
    allowed = {"kind", "efi_sources", "kernel_sources", "efi_entry", "kernel_entry",
               "defines", "include_paths", "kernel_linker_script"}
    allowed.add("modification_notice")
    unknown = set(data) - allowed
    if unknown:
        raise BuildError("unknown manifest keys: " + ", ".join(sorted(unknown)))
    if ("modification_notice" in data and data["modification_notice"] !=
            "Modified by K18 ARM contributors in 2026."):
        raise BuildError("invalid manifest modification_notice")
    kind = data.get("kind")
    if kind not in KINDS:
        raise BuildError("kind must be efi-only, kernel-only, or efi-kernel")
    for key in ("efi_sources", "kernel_sources", "defines", "include_paths"):
        if not isinstance(data.get(key), list) or any(not isinstance(item, str) for item in data[key]):
            raise BuildError(f"{key} must be an array of strings")
    needs_efi, needs_kernel = kind != "kernel-only", kind != "efi-only"
    if bool(data["efi_sources"]) != needs_efi:
        raise BuildError("efi_sources must be nonempty only for EFI build kinds")
    if bool(data["kernel_sources"]) != needs_kernel:
        raise BuildError("kernel_sources must be nonempty only for kernel build kinds")
    for key, required in (("efi_entry", needs_efi), ("kernel_entry", needs_kernel)):
        value = data.get(key)
        if required and (not isinstance(value, str) or not ENTRY.fullmatch(value)):
            raise BuildError(f"{key} must be a valid symbol name")
        if not required and value is not None:
            raise BuildError(f"{key} must be null for this build kind")
    if needs_kernel != bool(data.get("kernel_linker_script")):
        raise BuildError("kernel_linker_script is required only for kernel build kinds")
    if any(not DEFINE.fullmatch(item) for item in data["defines"]):
        raise BuildError("defines may contain only NAME or NAME=value entries")

    normalized = dict(data)
    normalized["efi_sources"] = [repo_path(item, "efi_sources entry") for item in data["efi_sources"]]
    normalized["kernel_sources"] = [repo_path(item, "kernel_sources entry") for item in data["kernel_sources"]]
    normalized["include_paths"] = [repo_path(item, "include_paths entry") for item in data["include_paths"]]
    if any(not path.is_dir() for path in normalized["include_paths"]):
        raise BuildError("include_paths entries must be existing directories")
    if needs_kernel:
        normalized["kernel_linker_script"] = repo_path(data["kernel_linker_script"], "kernel_linker_script")
        if not normalized["kernel_linker_script"].is_file():
            raise BuildError("kernel_linker_script must be an existing file")
    for key, sources in (("efi_sources", normalized["efi_sources"]),
                         ("kernel_sources", normalized["kernel_sources"])):
        if any(path.suffix != ".S" or not path.is_file() for path in sources):
            raise BuildError(f"{key} entries must be existing .S files")
        if len(set(sources)) != len(sources):
            raise BuildError(f"{key} contains duplicate sources")
        if len({path.stem for path in sources}) != len(sources):
            raise BuildError(f"{key} source basenames must be unique")
        if any(not OBJECT_STEM.fullmatch(path.stem) for path in sources):
            raise BuildError(f"{key} source basenames contain unsupported characters")
    return normalized, manifest_path


def enforce_product_policy(spec, manifest_path, *, https_ipv6: bool | None = None):
    """Reject model, test-only, and not-yet-integrated crypto inputs."""
    try:
        supplied = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BuildError(f"cannot read manifest for product policy: {error}") from error

    https_product = manifest_path.resolve() == HTTPS_PRODUCT_MANIFEST.resolve()
    if https_ipv6 is not None and not https_product:
        raise BuildError("address family selection applies only to the canonical HTTPS product")
    if not https_product and any(item.split("=", 1)[0] == "K18_IPV6_SERVICE"
                                 for item in spec["defines"]):
        raise BuildError("IPv6 service requires the canonical HTTPS product")
    if https_product:
        if __package__:
            from . import arm_https_manifest
        else:
            import arm_https_manifest
        try:
            expected = arm_https_manifest.manifest_spec(ipv6=https_ipv6 is not False)
        except (OSError, ValueError) as error:
            raise BuildError(f"canonical HTTPS product source set is unavailable: {error}") from error
        if supplied != expected:
            raise BuildError("HTTPS product manifest differs from the fixed local product source set")

    for key in ("efi_sources", "kernel_sources"):
        for original, resolved in zip(supplied[key], spec[key]):
            original_parts = {part.casefold() for part in Path(original).parts}
            resolved_parts = {part.casefold() for part in resolved.parts}
            if "test" in original_parts or "test" in resolved_parts:
                raise BuildError(f"product policy rejects test source: {original}")
            if PRODUCT_TEST_SOURCE_NAME.search(resolved.name):
                raise BuildError(f"product policy rejects test source name: {original}")
            if (not https_product and
                    resolved.name.casefold() in {name.casefold() for name in PRODUCT_FORBIDDEN_SOURCE_NAMES}):
                raise BuildError(f"product policy rejects unintegrated crypto source: {original}")

    test_defines = [item for item in spec["defines"]
                    if item.split("=", 1)[0].upper().endswith("_TEST")]
    if test_defines:
        raise BuildError("product policy rejects test-only defines: " + ", ".join(test_defines))


def output_path(value):
    out = Path(value)
    if not out.is_absolute():
        out = ROOT / out
    parent = (ROOT / "build/phase2").resolve()
    resolved = out.resolve(strict=False)
    if resolved == parent or not inside(resolved, parent):
        raise BuildError("output directory must be a child of build/phase2")
    # Existing symlinked parents may resolve elsewhere; verify after creation too.
    resolved.mkdir(parents=True, exist_ok=True)
    if not inside(resolved.resolve(strict=True), parent):
        raise BuildError("output directory resolves outside build/phase2")
    resolved = resolved.resolve(strict=True)
    if any(path.is_symlink() for path in resolved.iterdir()):
        raise BuildError("output directory must not contain symlinked entries")
    return resolved


class Runner:
    def __init__(self, out):
        self.out = out

    def run(self, name, command, *, cwd=None):
        executable = shutil.which(command[0])
        if executable is None:
            raise BuildError(f"required tool not found: {command[0]}")
        command = [executable, *map(str, command[1:])]
        result = subprocess.run(command, cwd=cwd or ROOT, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, errors="replace")
        (self.out / f"{name}.log").write_text(
            "$ " + shlex.join(command) + "\n" + result.stdout, encoding="utf-8")
        if result.returncode:
            raise BuildError(f"{name} failed ({result.returncode}); see {name}.log\n{result.stdout[-3000:]}")
        return result.stdout


def write_response(path, objects):
    path.write_text("".join(f'"{obj.name}"\n' for obj in objects), encoding="utf-8", newline="\n")


def build(manifest_arg, out_arg, *, product_policy=False, https_ipv6: bool | None = None):
    spec, manifest_path = parse_manifest(manifest_arg)
    if product_policy:
        enforce_product_policy(spec, manifest_path, https_ipv6=https_ipv6)
    live_profile_status = os.environ.get("LIVE_PROFILE_STATUS")
    if live_profile_status is not None:
        if live_profile_status not in ("0", "3"):
            raise BuildError("LIVE_PROFILE_STATUS must be 0 or 3")
        spec["defines"] = [
            ("K18_MMU_EXPECT_LIVE_STATUS=" + live_profile_status
             if define.startswith("K18_MMU_EXPECT_LIVE_STATUS=") else define)
            for define in spec["defines"]
        ]
    out = output_path(out_arg)
    runner = Runner(out)
    clang = os.environ.get("CLANG", "clang")
    link_efi = os.environ.get("LLD_LINK", "lld-link")
    link_kernel = os.environ.get("LD_LLD", "ld.lld")
    llvm_readobj = os.environ.get("LLVM_READOBJ", "llvm-readobj")
    llvm_readelf = os.environ.get("LLVM_READELF", "llvm-readelf")
    python = os.environ.get("PYTHON", sys.executable)
    tool_versions = []
    tools = [("clang", clang)]
    if spec["kind"] != "kernel-only":
        tools.extend((("lld-link", link_efi), ("llvm-readobj", llvm_readobj)))
    if spec["kind"] != "efi-only":
        tools.extend((("ld.lld", link_kernel), ("llvm-readelf", llvm_readelf)))
    for name, tool in tools:
        version = runner.run("version-" + name, [tool, "--version"])
        tool_versions.append(name + ": " + version.splitlines()[0])
    (out / "tool-versions.txt").write_text("\n".join(tool_versions) + "\n", encoding="utf-8")
    (out / "manifest.json").write_text(manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
    (out / "effective-defines.txt").write_text(
        "".join(define + "\n" for define in spec["defines"]), encoding="utf-8")
    common_flags = ["-fintegrated-as", *[f"-D{item}" for item in spec["defines"]]]
    include_flags = [f"-I{path}" for path in spec["include_paths"]]

    if spec["kind"] != "efi-only":
        sources = spec["kernel_sources"]
        objects = []
        for source in sources:
            obj = out / (source.stem + ".o")
            runner.run("compile-kernel-" + source.stem,
                       [clang, "--target=aarch64-unknown-none-elf", *common_flags,
                        *include_flags, "-c", source, "-o", obj])
            objects.append(obj)
        rsp = out / "KERNEL.rsp"
        write_response(rsp, objects)
        map_file = out / "kernel.map"
        runner.run("link-kernel", [link_kernel, "-pie", "--no-dynamic-linker", "-z",
                    "max-page-size=4096", "-T", spec["kernel_linker_script"], "-e",
                    spec["kernel_entry"], f"-Map={map_file.name}", "-o", "KERNEL.ELF",
                    "@KERNEL.rsp"], cwd=out)
        check = [python, ROOT / "tools/check_assembly_only.py", "--elf-response", rsp.name,
                 "--elf-map", map_file.name]
        check += [arg for obj in objects for arg in ("--object", obj.name)]
        runner.run("check-kernel-provenance", check, cwd=out)
        runner.run("check-kernel-elf", [python, ROOT / "tools/check_kernel_elf.py", "KERNEL.ELF"], cwd=out)
        readelf = runner.run("inspect-kernel", [llvm_readelf, "-h", "-l", "-r", "KERNEL.ELF"], cwd=out)
        (out / "kernel.readelf.txt").write_text(readelf, encoding="utf-8")
        symbols = runner.run("kernel-symbols", [llvm_readelf, "--symbols", "KERNEL.ELF"], cwd=out)
        (out / "kernel.symbols.txt").write_text(symbols, encoding="utf-8")
        undefined = [line for line in symbols.splitlines()
                     if re.search(r"\sUND\s+\S+\s*$", line)]
        if undefined:
            raise BuildError("kernel ELF has undefined symbols")
        if spec["kind"] == "efi-kernel":
            runner.run("generate-kernel-pin", [python, ROOT / "tools/mk_kernel_pin.py",
                        "--kernel", out / "KERNEL.ELF", "--output", out / "kernel_pin.inc"])

    if spec["kind"] != "kernel-only":
        sources = spec["efi_sources"]
        objects = []
        for source in sources:
            obj = out / (source.stem + ".obj")
            runner.run("compile-efi-" + source.stem,
                       [clang, "--target=aarch64-unknown-windows", *common_flags,
                        *include_flags, f"-I{out}", "-c", source, "-o", obj])
            objects.append(obj)
        headers = []
        for obj in objects:
            headers.append(runner.run("coff-headers-" + obj.stem,
                                      [llvm_readobj, "--file-headers", obj]))
        if any("IMAGE_FILE_MACHINE_ARM64 (0xAA64)" not in item for item in headers):
            raise BuildError("EFI source compiled to a non-AArch64 COFF object")
        rsp = out / "BOOTAA64.rsp"
        write_response(rsp, objects)
        map_file = out / "BOOTAA64.map"
        runner.run("link-efi", [link_efi, "/machine:arm64", "/subsystem:efi_application",
                    f"/entry:{spec['efi_entry']}", "/nodefaultlib", "/timestamp:0",
                    f"/map:{map_file}", "/out:BOOTAA64.EFI", "@BOOTAA64.rsp"], cwd=out)
        check = [python, ROOT / "tools/check_assembly_only.py", "--response-file", rsp.name,
                 "--map", map_file.name]
        check += [arg for source in sources for arg in ("--source", source)]
        runner.run("check-efi-provenance", check, cwd=out)
        imports = runner.run("efi-imports", [llvm_readobj, "--file-headers", "--coff-imports",
                            "BOOTAA64.EFI"], cwd=out)
        if not re.search(r"ImportTableRVA:\s*0x0", imports) or not re.search(r"ImportTableSize:\s*0x0", imports):
            raise BuildError("EFI image has an import table")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--product-policy", action="store_true",
                        help="reject test-only and not-yet-integrated product inputs")
    args = parser.parse_args()
    try:
        out = build(args.manifest, args.out, product_policy=args.product_policy)
    except (BuildError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"build_phase2_variant: {error}\n")
    print(f"built {out}")


if __name__ == "__main__":
    main()
