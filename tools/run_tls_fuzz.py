#!/usr/bin/env python3
"""Run the ClientHello libFuzzer target on a fresh deterministic corpus."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import tempfile

from tls_client_hello_corpus import corpus


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fuzzer", type=Path)
    parser.add_argument("--runs", type=int, default=50000)
    parser.add_argument("--seed", type=int, default=18122026)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory(prefix="k18-client-hello-corpus-") as directory:
        root = Path(directory)
        for name, data in corpus().items():
            (root / f"{name}.bin").write_bytes(data)
        subprocess.run([str(args.fuzzer), f"-runs={args.runs}",
                        f"-seed={args.seed}", "-max_len=17000", str(root)], check=True)


if __name__ == "__main__":
    main()
