#!/usr/bin/env bash
set -euo pipefail

binary=${1:-build/test_constant_time}
if ! command -v valgrind >/dev/null 2>&1; then
    echo "Valgrind is required for the constant-time taint check" >&2
    exit 77
fi
if [ ! -x "$binary" ]; then
    echo "constant-time test binary is missing: $binary" >&2
    exit 2
fi

logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

set +e
valgrind --quiet --tool=memcheck --track-origins=yes --error-exitcode=86 \
    "$binary" --regression 2>"$logs/regression.log"
regression_status=$?
set -e
if [ "$regression_status" -ne 86 ] ||
   ! grep -q "Conditional jump or move depends on uninitialised value" "$logs/regression.log"; then
    cat "$logs/regression.log" >&2
    echo "taint checker did not catch the intentional secret-dependent branch" >&2
    exit 1
fi

valgrind --tool=memcheck --track-origins=yes --error-exitcode=86 \
    "$binary" 2>"$logs/crypto.log" || {
        cat "$logs/crypto.log" >&2
        echo "constant-time crypto taint check reported an error" >&2
        exit 1
    }
if ! grep -q "ERROR SUMMARY: 0 errors" "$logs/crypto.log"; then
    cat "$logs/crypto.log" >&2
    echo "constant-time crypto run did not produce a clean Memcheck summary" >&2
    exit 1
fi

echo "Valgrind taint check passed (X25519, P-256, AES-GCM); intentional secret-branch regression detected"
