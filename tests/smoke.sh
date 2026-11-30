#!/usr/bin/env bash

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/latest/unshc.sh"
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

INPUT="$TEST_TMP/input file.sh.x"
printf 'not a real SHc binary\n' > "$INPUT" || exit 1

if "$SCRIPT" --help >"$TEST_TMP/help.out" 2>&1; then
        if ! grep -Fq 'Usage :' "$TEST_TMP/help.out"; then
                echo "FAIL: --help did not print usage" >&2
                exit 1
        fi
else
        echo "FAIL: --help returned a failure status" >&2
        exit 1
fi

if "$SCRIPT" --definitely-invalid "$INPUT" >"$TEST_TMP/invalid.out" 2>&1; then
        echo "FAIL: unknown option was accepted" >&2
        exit 1
fi

if "$SCRIPT" --arc4 'not-hex' "$INPUT" >"$TEST_TMP/offset.out" 2>&1; then
        echo "FAIL: non-hexadecimal ARC4 offset was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Invalid ARC4 offset' "$TEST_TMP/offset.out"; then
        echo "FAIL: invalid ARC4 offset did not produce the expected diagnostic" >&2
        exit 1
fi

echo "PASS: CLI smoke tests"
