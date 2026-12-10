# SPDX-License-Identifier: Apache-2.0
"""Verify the linker's complete object list and its reported COFF symbol origins."""

import argparse
from pathlib import Path
import re


def check_response(response_file, sources):
    for source in sources:
        if source.suffix != ".S" or not source.is_file():
            raise ValueError(f"expected an existing .S source: {source}")
    stems = {source.stem for source in sources}
    if len(stems) != len(sources):
        raise ValueError("assembly source stems must be unique")

    expected = {response_file.parent / (stem + ".obj") for stem in stems}
    seen = set()
    # The recipe emits one double-quoted path per line. Reject any other
    # syntax, including nested response files and additional linker options.
    for line in response_file.read_text().splitlines():
        match = re.fullmatch(r'"([^"\\\x00-\x1f]+)"', line)
        if not match:
            raise ValueError(f"invalid response file entry: {line!r}")
        obj = Path(match[1])
        if obj not in expected:
            raise ValueError(f"unlisted link input: {obj}")
        if obj in seen:
            raise ValueError(f"duplicate link input: {obj}")
        seen.add(obj)
    if expected - seen:
        raise ValueError(f"objects missing from response file: {sorted(map(str, expected - seen))}")
    return {obj.name for obj in expected}


def check_map(map_file, expected):
    seen = set()
    symbols = False
    for line in map_file.read_text().splitlines():
        if "Publics by Value" in line and "Lib:Object" in line:
            symbols = True
        elif symbols and re.match(r"^\s*[0-9a-fA-F]+:", line):
            fields = line.split(maxsplit=3)
            if len(fields) != 4:
                raise ValueError(f"incomplete map symbol: {line}")
            origin = fields[3].strip()
            if origin == "<absolute>":
                continue
            if origin not in expected:
                raise ValueError(f"unlisted link input: {origin}")
            seen.add(origin)
    if expected - seen:
        raise ValueError(f"objects missing from link map: {', '.join(sorted(expected - seen))}")


def check_elf_map(map_file, objects):
    expected = {str(Path(path)) for path in objects}
    if len(expected) != len(objects) or not expected:
        raise ValueError("ELF object list must be nonempty and unique")
    seen = set()
    for line in map_file.read_text().splitlines():
        if ".o:(" not in line:
            continue
        match = re.search(r"([^\s]+\.o):\(", line)
        if not match:
            raise ValueError(f"unrecognized ELF map input line: {line}")
        origin = match[1]
        if origin not in expected:
            raise ValueError(f"unlisted link input: {origin}")
        seen.add(origin)
    missing = expected - seen
    if missing:
        raise ValueError(f"objects missing from ELF link map: {', '.join(sorted(missing))}")


def check_elf_response(response_file, objects):
    expected = {str(Path(path)) for path in objects}
    if len(expected) != len(objects) or not expected:
        raise ValueError("ELF object list must be nonempty and unique")
    seen = set()
    for line in response_file.read_text().splitlines():
        match = re.fullmatch(r'"([^"\\\x00-\x1f]+)"', line)
        if not match:
            raise ValueError(f"invalid ELF response file entry: {line!r}")
        obj = match[1]
        if obj not in expected:
            raise ValueError(f"unlisted link input: {obj}")
        if obj in seen:
            raise ValueError(f"duplicate link input: {obj}")
        seen.add(obj)
    missing = expected - seen
    if missing:
        raise ValueError(f"objects missing from ELF response file: {', '.join(sorted(missing))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", type=Path)
    parser.add_argument("--source", type=Path, action="append")
    parser.add_argument("--response-file", type=Path)
    parser.add_argument("--elf-map", type=Path)
    parser.add_argument("--elf-response", type=Path)
    parser.add_argument("--object", type=Path, action="append", default=[])
    args = parser.parse_args()
    try:
        if args.elf_map is not None or args.elf_response is not None:
            if args.response_file is not None or args.map is not None or args.source:
                raise ValueError("ELF-map mode cannot be combined with COFF map arguments")
            if args.elf_map is None or args.elf_response is None:
                raise ValueError("ELF-map mode requires --elf-map and --elf-response")
            if not args.object:
                raise ValueError("ELF-map mode requires one or more --object arguments")
            check_elf_response(args.elf_response, args.object)
            check_elf_map(args.elf_map, args.object)
        else:
            if args.response_file is None or args.map is None or not args.source:
                raise ValueError("COFF mode requires --response-file, --map, and --source")
            if args.object:
                raise ValueError("--object is only valid with --elf-map")
            expected = check_response(args.response_file, args.source)
            check_map(args.map, expected)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
