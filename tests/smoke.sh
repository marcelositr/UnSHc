#!/usr/bin/env bash

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/latest/unshc.sh"

# ARC4 argument extraction must reject ambiguous over-counts instead of looping.
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$SCRIPT" ||
        ! grep -Fq 'Ambiguous ARC4 argument sizes: more than 14 candidates.' "$SCRIPT"; then
        echo "FAIL: ARC4 extraction lacks over-count guards" >&2
        exit 1
fi

# Password extraction must validate bounded sizes and exact recovered byte counts.
if ! grep -Eq '^[[:space:]]*KEY_ADDR=\$\{KEY_ADDR,,\}$' "$SCRIPT" || ! grep -Eq '^[[:space:]]*KEY_SIZE=\$\{KEY_SIZE,,\}$' "$SCRIPT"; then
        echo "FAIL: password extraction does not normalize hexadecimal operands" >&2
        exit 1
fi

for check in 'Extracted password size representation is too large.' \
        'Extracted password size is outside the supported range.' \
        'Extracted password data is incomplete or malformed.' \
        '[ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: password extraction is missing validation: $check" >&2
                exit 1
        fi
done

# Both SHc integrity pairs must be checked by the generated C engine.
for check in 'arc4(tst1, tst1_z);' 'key(tst1, tst1_z);' 'arc4(chk1, chk1_z);' \
        'arc4(tst2, tst2_z);' 'key(tst2, tst2_z);' 'arc4(chk2, chk2_z);' \
        'memcmp(tst1, chk1, tst1_z)' 'memcmp(tst2, chk2, tst2_z)'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: missing SHc integrity check: $check" >&2
                exit 1
        fi
done

# UnSHc must never launch a shell or another process from the generated C engine.
if grep -Eq '\b(execvp|execv|execl|execle|execlp|execve|system|popen)\s*\(' "$SCRIPT"; then
        echo "FAIL: generated C engine contains a process-execution primitive" >&2
        exit 1
fi
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

# ARC4 candidate selection must match an exact call count, not "14" inside an address.
if ! grep -Fq "'\$1 == 14 { print \$2 }'" "$SCRIPT"; then
        echo "FAIL: ARC4 candidate detection does not require exactly 14 calls" >&2
        exit 1
fi
FREQUENCY_INPUT="$TEST_TMP/call-frequency.txt"
printf '%s\n' '  1 14abcdef' ' 14 400f9b' > "$FREQUENCY_INPUT" || exit 1
FREQUENCY_MATCH=$(awk '$1 == 14 { print $2 }' "$FREQUENCY_INPUT")
if [ "$FREQUENCY_MATCH" != "400f9b" ]; then
        echo "FAIL: ARC4 frequency filter accepted an address containing 14" >&2
        exit 1
fi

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

# Functional regression fixture: a real SHc 3.8.9b binary.
FIXTURE="$ROOT/sample/test.sh.x"
FIXTURE_COPY="$TEST_TMP/sample binary.sh.x"
OUTPUT="$TEST_TMP/recovered source.sh"
cp -- "$FIXTURE" "$FIXTURE_COPY" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --outputfile "$OUTPUT" >"$TEST_TMP/decrypt.out" 2>&1; then
        cat "$TEST_TMP/decrypt.out" >&2
        echo "FAIL: decryption of the bundled SHc fixture failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$OUTPUT"; then
        echo "FAIL: recovered source does not contain expected fixture text" >&2
        exit 1
fi
if [ ! -s "$FIXTURE_COPY" ]; then
        echo "FAIL: input fixture was modified or removed" >&2
        exit 1
fi

# User-supplied dump files must survive cleanup, even when their paths contain spaces.
USER_DUMP="$TEST_TMP/user supplied dump.txt"
USER_STRINGS="$TEST_TMP/user supplied strings.txt"
USER_DUMP_OUTPUT="$TEST_TMP/recovered from supplied dumps.sh"
objdump -D "$FIXTURE_COPY" > "$USER_DUMP" || exit 1
objdump -s "$FIXTURE_COPY" > "$USER_STRINGS" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$USER_DUMP_OUTPUT" >"$TEST_TMP/supplied-dumps.out" 2>&1; then
        cat "$TEST_TMP/supplied-dumps.out" >&2
        echo "FAIL: decryption using supplied dump files failed" >&2
        exit 1
fi
if [ ! -s "$USER_DUMP" ] || [ ! -s "$USER_STRINGS" ]; then
        echo "FAIL: user-supplied dump files were removed or truncated" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$USER_DUMP_OUTPUT"; then
        echo "FAIL: supplied-dump recovery lacks expected source text" >&2
        exit 1
fi

# Explicit ARC4 offsets are case-insensitive hexadecimal input.
ARC4_OFFSET=$(grep -m 1 'ARC4 address call candidate' "$TEST_TMP/decrypt.out" | sed 's/.*0x//; s/].*//')
if [ -z "$ARC4_OFFSET" ]; then
        echo "FAIL: automatic ARC4 detection did not report its candidate" >&2
        cat "$TEST_TMP/decrypt.out" >&2
        exit 1
fi
UPPER_OUTPUT="$TEST_TMP/recovered with uppercase offset.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" --arc4 "${ARC4_OFFSET^^}" \
        --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$UPPER_OUTPUT" >"$TEST_TMP/uppercase-offset.out" 2>&1; then
        cat "$TEST_TMP/uppercase-offset.out" >&2
        echo "FAIL: uppercase ARC4 offset was not accepted" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_OUTPUT"; then
        echo "FAIL: uppercase ARC4 offset recovered incorrect source" >&2
        exit 1
fi

# Intel-syntax disassembly is another supported GNU objdump presentation.
INTEL_DUMP="$TEST_TMP/intel syntax dump.txt"
INTEL_OUTPUT="$TEST_TMP/recovered from intel syntax.sh"
if objdump -D -M intel "$FIXTURE_COPY" > "$INTEL_DUMP" 2>"$TEST_TMP/intel-objdump.err"; then
        if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$INTEL_DUMP" \
                --stringfile "$USER_STRINGS" --outputfile "$INTEL_OUTPUT" \
                >"$TEST_TMP/intel-recovery.out" 2>&1; then
                cat "$TEST_TMP/intel-recovery.out" >&2
                echo "FAIL: recovery using Intel-syntax disassembly failed" >&2
                exit 1
        fi
        if ! grep -Fq "I'm a super critical and private script !" "$INTEL_OUTPUT"; then
                echo "FAIL: Intel-syntax disassembly recovered incorrect source" >&2
                exit 1
        fi
else
        echo "FAIL: GNU objdump does not support Intel syntax on this runner" >&2
        cat "$TEST_TMP/intel-objdump.err" >&2
        exit 1
fi

# Malformed string data must be rejected before any output is installed.
BAD_STRINGS="$TEST_TMP/malformed strings.txt"
BAD_OUTPUT="$TEST_TMP/should not exist.sh"
printf 'not an objdump string dump\\n' > "$BAD_STRINGS" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$BAD_STRINGS" \
        --outputfile "$BAD_OUTPUT" >"$TEST_TMP/malformed.out" 2>&1; then
        echo "FAIL: malformed string dump was accepted" >&2
        exit 1
fi
if [ -e "$BAD_OUTPUT" ]; then
        echo "FAIL: malformed input left a partial output file" >&2
        exit 1
fi
if ! grep -Fq 'Extracted ARC4 argument data is incomplete or malformed.' "$TEST_TMP/malformed.out"; then
        echo "FAIL: malformed dump did not reach the expected parser validation" >&2
        cat "$TEST_TMP/malformed.out" >&2
        exit 1
fi

# Malformed disassembly must fail cleanly before creating an output file.
BAD_DUMP="$TEST_TMP/malformed disassembly.txt"
BAD_DUMP_OUTPUT="$TEST_TMP/no output from malformed disassembly.sh"
printf 'not an objdump disassembly\\n' > "$BAD_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --arc4 000000 --dumpfile "$BAD_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$BAD_DUMP_OUTPUT" \
        >"$TEST_TMP/bad-disassembly.out" 2>&1; then
        echo "FAIL: malformed disassembly was accepted" >&2
        exit 1
fi
if [ -e "$BAD_DUMP_OUTPUT" ]; then
        echo "FAIL: malformed disassembly left an output file" >&2
        exit 1
fi
if ! grep -Fq 'Unable to extract addresses of 14 arc4 args' "$TEST_TMP/bad-disassembly.out"; then
        echo "FAIL: malformed disassembly did not reach the expected validation" >&2
        cat "$TEST_TMP/bad-disassembly.out" >&2
        exit 1
fi

# Existing output must be rejected without changing its contents.
EXISTING_OUTPUT="$TEST_TMP/do not overwrite.sh"
printf 'keep this exact content\n' > "$EXISTING_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$EXISTING_OUTPUT" >"$TEST_TMP/overwrite.out" 2>&1; then
        echo "FAIL: existing output file was overwritten" >&2
        exit 1
fi
if [ "$(cat "$EXISTING_OUTPUT")" != "keep this exact content" ]; then
        echo "FAIL: existing output file contents changed" >&2
        exit 1
fi

echo "PASS: CLI smoke tests"
 "$SCRIPT" || ! grep -Eq '^[[:space:]]*KEY_SIZE=\$\{KEY_SIZE,,\}
        echo "FAIL: password extraction does not normalize hexadecimal operands" >&2
        exit 1
fi

for check in 'Extracted password size representation is too large.' \
        'Extracted password size is outside the supported range.' \
        'Extracted password data is incomplete or malformed.' \
        '[ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: password extraction is missing validation: $check" >&2
                exit 1
        fi
done

# Both SHc integrity pairs must be checked by the generated C engine.
for check in 'arc4(tst1, tst1_z);' 'key(tst1, tst1_z);' 'arc4(chk1, chk1_z);' \
        'arc4(tst2, tst2_z);' 'key(tst2, tst2_z);' 'arc4(chk2, chk2_z);' \
        'memcmp(tst1, chk1, tst1_z)' 'memcmp(tst2, chk2, tst2_z)'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: missing SHc integrity check: $check" >&2
                exit 1
        fi
done

# UnSHc must never launch a shell or another process from the generated C engine.
if grep -Eq '\b(execvp|execv|execl|execle|execlp|execve|system|popen)\s*\(' "$SCRIPT"; then
        echo "FAIL: generated C engine contains a process-execution primitive" >&2
        exit 1
fi
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

# ARC4 candidate selection must match an exact call count, not "14" inside an address.
if ! grep -Fq "'\$1 == 14 { print \$2 }'" "$SCRIPT"; then
        echo "FAIL: ARC4 candidate detection does not require exactly 14 calls" >&2
        exit 1
fi
FREQUENCY_INPUT="$TEST_TMP/call-frequency.txt"
printf '%s\n' '  1 14abcdef' ' 14 400f9b' > "$FREQUENCY_INPUT" || exit 1
FREQUENCY_MATCH=$(awk '$1 == 14 { print $2 }' "$FREQUENCY_INPUT")
if [ "$FREQUENCY_MATCH" != "400f9b" ]; then
        echo "FAIL: ARC4 frequency filter accepted an address containing 14" >&2
        exit 1
fi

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

# Functional regression fixture: a real SHc 3.8.9b binary.
FIXTURE="$ROOT/sample/test.sh.x"
FIXTURE_COPY="$TEST_TMP/sample binary.sh.x"
OUTPUT="$TEST_TMP/recovered source.sh"
cp -- "$FIXTURE" "$FIXTURE_COPY" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --outputfile "$OUTPUT" >"$TEST_TMP/decrypt.out" 2>&1; then
        cat "$TEST_TMP/decrypt.out" >&2
        echo "FAIL: decryption of the bundled SHc fixture failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$OUTPUT"; then
        echo "FAIL: recovered source does not contain expected fixture text" >&2
        exit 1
fi
if [ ! -s "$FIXTURE_COPY" ]; then
        echo "FAIL: input fixture was modified or removed" >&2
        exit 1
fi

# User-supplied dump files must survive cleanup, even when their paths contain spaces.
USER_DUMP="$TEST_TMP/user supplied dump.txt"
USER_STRINGS="$TEST_TMP/user supplied strings.txt"
USER_DUMP_OUTPUT="$TEST_TMP/recovered from supplied dumps.sh"
objdump -D "$FIXTURE_COPY" > "$USER_DUMP" || exit 1
objdump -s "$FIXTURE_COPY" > "$USER_STRINGS" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$USER_DUMP_OUTPUT" >"$TEST_TMP/supplied-dumps.out" 2>&1; then
        cat "$TEST_TMP/supplied-dumps.out" >&2
        echo "FAIL: decryption using supplied dump files failed" >&2
        exit 1
fi
if [ ! -s "$USER_DUMP" ] || [ ! -s "$USER_STRINGS" ]; then
        echo "FAIL: user-supplied dump files were removed or truncated" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$USER_DUMP_OUTPUT"; then
        echo "FAIL: supplied-dump recovery lacks expected source text" >&2
        exit 1
fi

# Explicit ARC4 offsets are case-insensitive hexadecimal input.
ARC4_OFFSET=$(grep -m 1 'ARC4 address call candidate' "$TEST_TMP/decrypt.out" | sed 's/.*0x//; s/].*//')
if [ -z "$ARC4_OFFSET" ]; then
        echo "FAIL: automatic ARC4 detection did not report its candidate" >&2
        cat "$TEST_TMP/decrypt.out" >&2
        exit 1
fi
UPPER_OUTPUT="$TEST_TMP/recovered with uppercase offset.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" --arc4 "${ARC4_OFFSET^^}" \
        --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$UPPER_OUTPUT" >"$TEST_TMP/uppercase-offset.out" 2>&1; then
        cat "$TEST_TMP/uppercase-offset.out" >&2
        echo "FAIL: uppercase ARC4 offset was not accepted" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_OUTPUT"; then
        echo "FAIL: uppercase ARC4 offset recovered incorrect source" >&2
        exit 1
fi

# Intel-syntax disassembly is another supported GNU objdump presentation.
INTEL_DUMP="$TEST_TMP/intel syntax dump.txt"
INTEL_OUTPUT="$TEST_TMP/recovered from intel syntax.sh"
if objdump -D -M intel "$FIXTURE_COPY" > "$INTEL_DUMP" 2>"$TEST_TMP/intel-objdump.err"; then
        if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$INTEL_DUMP" \
                --stringfile "$USER_STRINGS" --outputfile "$INTEL_OUTPUT" \
                >"$TEST_TMP/intel-recovery.out" 2>&1; then
                cat "$TEST_TMP/intel-recovery.out" >&2
                echo "FAIL: recovery using Intel-syntax disassembly failed" >&2
                exit 1
        fi
        if ! grep -Fq "I'm a super critical and private script !" "$INTEL_OUTPUT"; then
                echo "FAIL: Intel-syntax disassembly recovered incorrect source" >&2
                exit 1
        fi
else
        echo "FAIL: GNU objdump does not support Intel syntax on this runner" >&2
        cat "$TEST_TMP/intel-objdump.err" >&2
        exit 1
fi

# Malformed string data must be rejected before any output is installed.
BAD_STRINGS="$TEST_TMP/malformed strings.txt"
BAD_OUTPUT="$TEST_TMP/should not exist.sh"
printf 'not an objdump string dump\\n' > "$BAD_STRINGS" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$BAD_STRINGS" \
        --outputfile "$BAD_OUTPUT" >"$TEST_TMP/malformed.out" 2>&1; then
        echo "FAIL: malformed string dump was accepted" >&2
        exit 1
fi
if [ -e "$BAD_OUTPUT" ]; then
        echo "FAIL: malformed input left a partial output file" >&2
        exit 1
fi
if ! grep -Fq 'Extracted ARC4 argument data is incomplete or malformed.' "$TEST_TMP/malformed.out"; then
        echo "FAIL: malformed dump did not reach the expected parser validation" >&2
        cat "$TEST_TMP/malformed.out" >&2
        exit 1
fi

# Malformed disassembly must fail cleanly before creating an output file.
BAD_DUMP="$TEST_TMP/malformed disassembly.txt"
BAD_DUMP_OUTPUT="$TEST_TMP/no output from malformed disassembly.sh"
printf 'not an objdump disassembly\\n' > "$BAD_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --arc4 000000 --dumpfile "$BAD_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$BAD_DUMP_OUTPUT" \
        >"$TEST_TMP/bad-disassembly.out" 2>&1; then
        echo "FAIL: malformed disassembly was accepted" >&2
        exit 1
fi
if [ -e "$BAD_DUMP_OUTPUT" ]; then
        echo "FAIL: malformed disassembly left an output file" >&2
        exit 1
fi
if ! grep -Fq 'Unable to extract addresses of 14 arc4 args' "$TEST_TMP/bad-disassembly.out"; then
        echo "FAIL: malformed disassembly did not reach the expected validation" >&2
        cat "$TEST_TMP/bad-disassembly.out" >&2
        exit 1
fi

# Existing output must be rejected without changing its contents.
EXISTING_OUTPUT="$TEST_TMP/do not overwrite.sh"
printf 'keep this exact content\n' > "$EXISTING_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$EXISTING_OUTPUT" >"$TEST_TMP/overwrite.out" 2>&1; then
        echo "FAIL: existing output file was overwritten" >&2
        exit 1
fi
if [ "$(cat "$EXISTING_OUTPUT")" != "keep this exact content" ]; then
        echo "FAIL: existing output file contents changed" >&2
        exit 1
fi

echo "PASS: CLI smoke tests"
 "$SCRIPT"; then
        echo "FAIL: password extraction does not normalize hexadecimal operands" >&2
        exit 1
fi

for check in 'Extracted password size representation is too large.' \
        'Extracted password size is outside the supported range.' \
        'Extracted password data is incomplete or malformed.' \
        '[ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: password extraction is missing validation: $check" >&2
                exit 1
        fi
done

# Both SHc integrity pairs must be checked by the generated C engine.
for check in 'arc4(tst1, tst1_z);' 'key(tst1, tst1_z);' 'arc4(chk1, chk1_z);' \
        'arc4(tst2, tst2_z);' 'key(tst2, tst2_z);' 'arc4(chk2, chk2_z);' \
        'memcmp(tst1, chk1, tst1_z)' 'memcmp(tst2, chk2, tst2_z)'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: missing SHc integrity check: $check" >&2
                exit 1
        fi
done

# UnSHc must never launch a shell or another process from the generated C engine.
if grep -Eq '\b(execvp|execv|execl|execle|execlp|execve|system|popen)\s*\(' "$SCRIPT"; then
        echo "FAIL: generated C engine contains a process-execution primitive" >&2
        exit 1
fi
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

# ARC4 candidate selection must match an exact call count, not "14" inside an address.
if ! grep -Fq "'\$1 == 14 { print \$2 }'" "$SCRIPT"; then
        echo "FAIL: ARC4 candidate detection does not require exactly 14 calls" >&2
        exit 1
fi
FREQUENCY_INPUT="$TEST_TMP/call-frequency.txt"
printf '%s\n' '  1 14abcdef' ' 14 400f9b' > "$FREQUENCY_INPUT" || exit 1
FREQUENCY_MATCH=$(awk '$1 == 14 { print $2 }' "$FREQUENCY_INPUT")
if [ "$FREQUENCY_MATCH" != "400f9b" ]; then
        echo "FAIL: ARC4 frequency filter accepted an address containing 14" >&2
        exit 1
fi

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

# Functional regression fixture: a real SHc 3.8.9b binary.
FIXTURE="$ROOT/sample/test.sh.x"
FIXTURE_COPY="$TEST_TMP/sample binary.sh.x"
OUTPUT="$TEST_TMP/recovered source.sh"
cp -- "$FIXTURE" "$FIXTURE_COPY" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --outputfile "$OUTPUT" >"$TEST_TMP/decrypt.out" 2>&1; then
        cat "$TEST_TMP/decrypt.out" >&2
        echo "FAIL: decryption of the bundled SHc fixture failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$OUTPUT"; then
        echo "FAIL: recovered source does not contain expected fixture text" >&2
        exit 1
fi
if [ ! -s "$FIXTURE_COPY" ]; then
        echo "FAIL: input fixture was modified or removed" >&2
        exit 1
fi

# User-supplied dump files must survive cleanup, even when their paths contain spaces.
USER_DUMP="$TEST_TMP/user supplied dump.txt"
USER_STRINGS="$TEST_TMP/user supplied strings.txt"
USER_DUMP_OUTPUT="$TEST_TMP/recovered from supplied dumps.sh"
objdump -D "$FIXTURE_COPY" > "$USER_DUMP" || exit 1
objdump -s "$FIXTURE_COPY" > "$USER_STRINGS" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$USER_DUMP_OUTPUT" >"$TEST_TMP/supplied-dumps.out" 2>&1; then
        cat "$TEST_TMP/supplied-dumps.out" >&2
        echo "FAIL: decryption using supplied dump files failed" >&2
        exit 1
fi
if [ ! -s "$USER_DUMP" ] || [ ! -s "$USER_STRINGS" ]; then
        echo "FAIL: user-supplied dump files were removed or truncated" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$USER_DUMP_OUTPUT"; then
        echo "FAIL: supplied-dump recovery lacks expected source text" >&2
        exit 1
fi

# Explicit ARC4 offsets are case-insensitive hexadecimal input.
ARC4_OFFSET=$(grep -m 1 'ARC4 address call candidate' "$TEST_TMP/decrypt.out" | sed 's/.*0x//; s/].*//')
if [ -z "$ARC4_OFFSET" ]; then
        echo "FAIL: automatic ARC4 detection did not report its candidate" >&2
        cat "$TEST_TMP/decrypt.out" >&2
        exit 1
fi
UPPER_OUTPUT="$TEST_TMP/recovered with uppercase offset.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" --arc4 "${ARC4_OFFSET^^}" \
        --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$UPPER_OUTPUT" >"$TEST_TMP/uppercase-offset.out" 2>&1; then
        cat "$TEST_TMP/uppercase-offset.out" >&2
        echo "FAIL: uppercase ARC4 offset was not accepted" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_OUTPUT"; then
        echo "FAIL: uppercase ARC4 offset recovered incorrect source" >&2
        exit 1
fi

# Intel-syntax disassembly is another supported GNU objdump presentation.
INTEL_DUMP="$TEST_TMP/intel syntax dump.txt"
INTEL_OUTPUT="$TEST_TMP/recovered from intel syntax.sh"
if objdump -D -M intel "$FIXTURE_COPY" > "$INTEL_DUMP" 2>"$TEST_TMP/intel-objdump.err"; then
        if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$INTEL_DUMP" \
                --stringfile "$USER_STRINGS" --outputfile "$INTEL_OUTPUT" \
                >"$TEST_TMP/intel-recovery.out" 2>&1; then
                cat "$TEST_TMP/intel-recovery.out" >&2
                echo "FAIL: recovery using Intel-syntax disassembly failed" >&2
                exit 1
        fi
        if ! grep -Fq "I'm a super critical and private script !" "$INTEL_OUTPUT"; then
                echo "FAIL: Intel-syntax disassembly recovered incorrect source" >&2
                exit 1
        fi
else
        echo "FAIL: GNU objdump does not support Intel syntax on this runner" >&2
        cat "$TEST_TMP/intel-objdump.err" >&2
        exit 1
fi

# Malformed string data must be rejected before any output is installed.
BAD_STRINGS="$TEST_TMP/malformed strings.txt"
BAD_OUTPUT="$TEST_TMP/should not exist.sh"
printf 'not an objdump string dump\\n' > "$BAD_STRINGS" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$BAD_STRINGS" \
        --outputfile "$BAD_OUTPUT" >"$TEST_TMP/malformed.out" 2>&1; then
        echo "FAIL: malformed string dump was accepted" >&2
        exit 1
fi
if [ -e "$BAD_OUTPUT" ]; then
        echo "FAIL: malformed input left a partial output file" >&2
        exit 1
fi
if ! grep -Fq 'Extracted ARC4 argument data is incomplete or malformed.' "$TEST_TMP/malformed.out"; then
        echo "FAIL: malformed dump did not reach the expected parser validation" >&2
        cat "$TEST_TMP/malformed.out" >&2
        exit 1
fi

# Malformed disassembly must fail cleanly before creating an output file.
BAD_DUMP="$TEST_TMP/malformed disassembly.txt"
BAD_DUMP_OUTPUT="$TEST_TMP/no output from malformed disassembly.sh"
printf 'not an objdump disassembly\\n' > "$BAD_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --arc4 000000 --dumpfile "$BAD_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$BAD_DUMP_OUTPUT" \
        >"$TEST_TMP/bad-disassembly.out" 2>&1; then
        echo "FAIL: malformed disassembly was accepted" >&2
        exit 1
fi
if [ -e "$BAD_DUMP_OUTPUT" ]; then
        echo "FAIL: malformed disassembly left an output file" >&2
        exit 1
fi
if ! grep -Fq 'Unable to extract addresses of 14 arc4 args' "$TEST_TMP/bad-disassembly.out"; then
        echo "FAIL: malformed disassembly did not reach the expected validation" >&2
        cat "$TEST_TMP/bad-disassembly.out" >&2
        exit 1
fi

# Existing output must be rejected without changing its contents.
EXISTING_OUTPUT="$TEST_TMP/do not overwrite.sh"
printf 'keep this exact content\n' > "$EXISTING_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$EXISTING_OUTPUT" >"$TEST_TMP/overwrite.out" 2>&1; then
        echo "FAIL: existing output file was overwritten" >&2
        exit 1
fi
if [ "$(cat "$EXISTING_OUTPUT")" != "keep this exact content" ]; then
        echo "FAIL: existing output file contents changed" >&2
        exit 1
fi

echo "PASS: CLI smoke tests"
