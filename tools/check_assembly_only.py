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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", type=Path, required=True)
    parser.add_argument("--source", type=Path, action="append", required=True)
    parser.add_argument("--response-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        expected = check_response(args.response_file, args.source)
        check_map(args.map, expected)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
