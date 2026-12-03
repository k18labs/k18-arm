"""Check the Lib:Object column of an LLD COFF link map against the assembly inputs."""

import argparse
from pathlib import Path
import re


def check(map_file, sources, objects):
    for source in sources:
        if source.suffix != ".S" or not source.is_file():
            raise ValueError(f"expected an existing .S source: {source}")
    stems = {source.stem for source in sources}
    if len(stems) != len(sources):
        raise ValueError("assembly source stems must be unique")

    for obj in objects:
        if obj.stem not in stems or obj.suffix != ".obj":
            raise ValueError(f"object has no matching .S source: {obj}")
    if len(objects) != len(stems) or {obj.stem for obj in objects} != stems:
        raise ValueError("each assembly source must have exactly one listed object")

    expected = {obj.name for obj in objects}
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
    parser.add_argument("--object", type=Path, action="append", required=True)
    args = parser.parse_args()
    try:
        check(args.map, args.source, args.object)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
