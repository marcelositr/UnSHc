#!/usr/bin/env bash

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SMOKE_START=$SECONDS
SCRIPT="$ROOT/src/unshc.sh"

# ARC4 argument extraction must reject ambiguous over-counts instead of looping.
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than $arc4_list_count candidates.' "$SCRIPT" ||
        ! grep -Fq 'Ambiguous ARC4 argument sizes: more than $arc4_list_count candidates.' "$SCRIPT"; then
        echo "FAIL: ARC4 extraction lacks over-count guards" >&2
        exit 1
fi

# Final review: tracked-register state is initialized at the top and
# unexported like every other script variable, and generic_file()
# propagates a failed write instead of masking it behind later ones.
for check in 'ARC4_TRACKED=0' 'TRACKED_KEY_ADDR=""' 'TRACKED_KEY_SIZE=""' \
        'ARC4_TRACKED TRACKED_KEY_ADDR TRACKED_KEY_SIZE'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: tracked-register state not initialized/unexported: $check" >&2
                exit 1
        fi
done
if [ "$(grep -Fc '<< EOF || return 1' "$SCRIPT")" -ne 2 ]; then
        echo "FAIL: generic_file() heredoc writes do not both propagate failure" >&2
        exit 1
fi

# Password extraction must validate bounded sizes and exact recovered byte counts.
if ! grep -Eq '^[[:space:]]*KEY_ADDR=\$\{KEY_ADDR,,\}$' "$SCRIPT" || ! grep -Eq '^[[:space:]]*KEY_SIZE=\$\{KEY_SIZE,,\}$' "$SCRIPT"; then
        echo "FAIL: password extraction does not normalize hexadecimal operands" >&2
        exit 1
fi

	# shellcheck disable=SC2016
for check in 'Extracted password size representation is too large.' \
        'Extracted password size is outside the supported range.' \
        'Extracted password data is incomplete or malformed in string dump:' \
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

# SHc text_z includes the final NUL; emit its exact payload length without strlen truncation.
if ! grep -Fq 'text[text_z - 1] !=' "$SCRIPT" ||
        ! grep -Fq 'fwrite(text, 1, (size_t)(text_z - 1), stdout)' "$SCRIPT"; then
        echo "FAIL: generated C does not validate and write the explicit SHc text length" >&2
        exit 1
fi

# UnSHc must never launch a shell or another process from the generated C engine.
if grep -Eq '\b(execvp|execv|execl|execle|execlp|execve|system|popen)\s*\(' "$SCRIPT"; then
        echo "FAIL: generated C engine contains a process-execution primitive" >&2
        exit 1
fi
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

# The script fixes PATH internally, so test doubles can no longer ride the
# inherited PATH. Doubles run through a copy of the script whose fixed PATH
# assignment -- and only that line -- is replaced with the double
# directory; the real script is proven separately against a hostile PATH.
script_with_path() {
        local copy quoted_path
        copy=$(mktemp "$TEST_TMP/unshc-path.XXXXXX.sh") || exit 1
        quoted_path=$(printf '%q' "$1")
        awk -v replacement="PATH=$quoted_path" '
                !done && /^PATH=\/usr\/local\/sbin:/ {
                        print replacement
                        done = 1
                        next
                }
                { print }
                END { if (!done) exit 1 }
        ' "$SCRIPT" > "$copy" || exit 1
        chmod +x "$copy" || exit 1
        printf '%s\n' "$copy"
}

# Missing rm must be detected before allocating a private temporary directory.
# Help/version need no toolchain at all (covered below); processing does.
NO_RM_BIN="$TEST_TMP/no-rm-bin"
NO_RM_TMP="$TEST_TMP/no-rm-tmp"
mkdir -- "$NO_RM_BIN" "$NO_RM_TMP" || exit 1
for dependency in objdump grep cut uniq sort gcc wc awk sed tr head tail mktemp chmod mv; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$NO_RM_BIN/$dependency" || exit 1
done
NO_RM_SCRIPT=$(script_with_path "$NO_RM_BIN")
if TMPDIR="$NO_RM_TMP" "$NO_RM_SCRIPT" "$ROOT/tests/fixtures/legacy-3.8.9b.sh.x" \
        >"$TEST_TMP/missing-rm.out" 2>&1; then
        echo "FAIL: script ran when required rm command was missing" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: rm' "$TEST_TMP/missing-rm.out"; then
        cat "$TEST_TMP/missing-rm.out" >&2
        echo "FAIL: missing rm did not produce the expected diagnostic" >&2
        exit 1
fi
if compgen -G "$NO_RM_TMP/unshc.*" >/dev/null; then
        echo "FAIL: script allocated a temporary directory before checking rm" >&2
        exit 1
fi

# mktemp itself must be available before attempting temporary directory creation.
NO_MKTEMP_BIN="$TEST_TMP/no-mktemp-bin"
NO_MKTEMP_TMP="$TEST_TMP/no-mktemp-tmp"
mkdir -- "$NO_MKTEMP_BIN" "$NO_MKTEMP_TMP" || exit 1
for dependency in objdump grep cut rm uniq sort gcc wc awk sed tr head tail chmod mv; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$NO_MKTEMP_BIN/$dependency" || exit 1
done
NO_MKTEMP_SCRIPT=$(script_with_path "$NO_MKTEMP_BIN")
if TMPDIR="$NO_MKTEMP_TMP" "$NO_MKTEMP_SCRIPT" "$ROOT/tests/fixtures/legacy-3.8.9b.sh.x" \
        >"$TEST_TMP/missing-mktemp.out" 2>&1; then
        echo "FAIL: script ran when required mktemp command was missing" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: mktemp' "$TEST_TMP/missing-mktemp.out"; then
        cat "$TEST_TMP/missing-mktemp.out" >&2
        echo "FAIL: missing mktemp did not produce the expected diagnostic" >&2
        exit 1
fi
if compgen -G "$NO_MKTEMP_TMP/unshc.*" >/dev/null; then
        echo "FAIL: script allocated a temporary directory without mktemp" >&2
        exit 1
fi

# --help and --version need no toolchain and create no temporary directory:
# the manual parser runs before bootstrap, with an empty PATH directory.
HELP_MINIMAL_BIN="$TEST_TMP/help-minimal-bin"
HELP_MINIMAL_TMP="$TEST_TMP/help-minimal-tmp"
mkdir -- "$HELP_MINIMAL_BIN" "$HELP_MINIMAL_TMP" || exit 1
HELP_MINIMAL_SCRIPT=$(script_with_path "$HELP_MINIMAL_BIN")
if ! TMPDIR="$HELP_MINIMAL_TMP" "$HELP_MINIMAL_SCRIPT" --help \
        >"$TEST_TMP/minimal-help.out" 2>&1; then
        cat "$TEST_TMP/minimal-help.out" >&2
        echo "FAIL: --help required non-bootstrap processing dependencies" >&2
        exit 1
fi
if ! grep -Fq 'Usage :' "$TEST_TMP/minimal-help.out"; then
        echo "FAIL: minimal-dependency --help did not print usage" >&2
        exit 1
fi
if ! TMPDIR="$HELP_MINIMAL_TMP" "$HELP_MINIMAL_SCRIPT" --version \
        >"$TEST_TMP/minimal-version.out" 2>&1; then
        cat "$TEST_TMP/minimal-version.out" >&2
        echo "FAIL: --version required processing dependencies" >&2
        exit 1
fi
if ! grep -Eq '^UnSHc [0-9]' "$TEST_TMP/minimal-version.out"; then
        echo "FAIL: --version did not print a version line" >&2
        exit 1
fi
if compgen -G "$HELP_MINIMAL_TMP/unshc.*" >/dev/null; then
        echo "FAIL: --help/--version allocated a temporary directory" >&2
        exit 1
fi

# Exercise the actual generated key() implementation across 256-byte boundaries.
KEY_TEST_C="$TEST_TMP/key-boundary-test.c"
KEY_TEST_BIN="$TEST_TMP/key-boundary-test"
cat > "$KEY_TEST_C" <<'EOF'
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static unsigned char stte[256], indx, kndx;

void stte_0(void)
{
        indx = kndx = 0;
        do {
                stte[indx] = indx;
        } while (++indx);
}
EOF
awk '
        /^void key\(void \* str, int len\)$/ { capture = 1 }
        capture { print }
        capture && /^}/ { exit }
' "$SCRIPT" >> "$KEY_TEST_C" || exit 1
cat >> "$KEY_TEST_C" <<'EOF'

static void reference_key(unsigned char state[256], unsigned char *index,
        unsigned char *key_index, const unsigned char *data, size_t length)
{
        size_t offset = 0;

        while (length > 0) {
                unsigned int remaining_steps = 256U - *index;

                for (unsigned int step = 0; step < remaining_steps; step++) {
                        unsigned char tmp = state[*index];
                        *key_index += tmp;
                        *key_index += data[offset + (*index % length)];
                        state[*index] = state[*key_index];
                        state[*key_index] = tmp;
                        (*index)++;
                }
                if (length <= 256)
                        break;
                offset += 256;
                length -= 256;
        }
}

int main(void)
{
        const size_t lengths[] = {1, 255, 256, 257, 511, 512, 513, 1024};
        const unsigned char starts[] = {0, 1, 94, 255};
        unsigned char data[1024], expected[256], expected_index, expected_key_index;

        for (size_t i = 0; i < sizeof(data); i++)
                data[i] = (unsigned char)((i * 73U + 19U) & 0xffU);

        for (size_t start = 0; start < sizeof(starts); start++) {
                for (size_t n = 0; n < sizeof(lengths) / sizeof(lengths[0]); n++) {
                        stte_0();
                        for (size_t i = 0; i < sizeof(expected); i++)
                                expected[i] = (unsigned char)i;
                        indx = starts[start];
                        expected_index = starts[start];
                        expected_key_index = 0;

                        key(data, (int)lengths[n]);
                        reference_key(expected, &expected_index, &expected_key_index,
                                data, lengths[n]);

                        if (memcmp(stte, expected, sizeof(stte)) != 0 ||
                                indx != expected_index || kndx != expected_key_index) {
                                for (size_t i = 0; i < sizeof(stte); i++) {
                                        if (stte[i] != expected[i]) {
                                                fprintf(stderr,
                                                        "first state mismatch at %zu: actual=%u expected=%u\n",
                                                        i, stte[i], expected[i]);
                                                break;
                                        }
                                }
                                fprintf(stderr,
                                        "key() mismatch at start %u, length %zu, indx=%u/%u, kndx=%u/%u\n",
                                        starts[start], lengths[n], indx, expected_index,
                                        kndx, expected_key_index);
                                return 1;
                        }
                }
        }
        return 0;
}
EOF
if ! gcc -Wall -Wextra -Wformat=2 -Werror -o "$KEY_TEST_BIN" "$KEY_TEST_C"; then
        echo "FAIL: could not compile ARC4 key boundary regression test" >&2
        exit 1
fi
if ! "$KEY_TEST_BIN"; then
        echo "FAIL: ARC4 key expansion differs across 256-byte boundaries" >&2
        exit 1
fi

# Help creates no temporary directory, so even a leading-dash TMPDIR is inert.
TMPDIR_DASH_PARENT="$TEST_TMP/-temporary parent"
mkdir -- "$TMPDIR_DASH_PARENT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                TMPDIR="-temporary parent" "$SCRIPT" --help
) >"$TEST_TMP/tmpdir-leading-dash.out" 2>&1; then
        cat "$TEST_TMP/tmpdir-leading-dash.out" >&2
        echo "FAIL: --help with a leading-dash TMPDIR was rejected" >&2
        exit 1
fi
if ! grep -Fq 'Usage :' "$TEST_TMP/tmpdir-leading-dash.out"; then
        echo "FAIL: help output missing when using a leading-dash TMPDIR" >&2
        exit 1
fi

# ARC4 candidate selection must match an exact call count (14 classic
# or 15 with the shc >= 3.9.8 mask call; 12 only as the shc -H
# fallback when no 14/15 candidate exists), not "14" inside an address.
if ! grep -Fq "'\$1 == 14 || \$1 == 15 { print \$2 }'" "$SCRIPT" ||
        ! grep -Fq "'\$1 == 12 { print \$2 }'" "$SCRIPT"; then
        echo "FAIL: ARC4 candidate detection does not require exactly 14, 15 or fallback 12 calls" >&2
        exit 1
fi
FREQUENCY_INPUT="$TEST_TMP/call-frequency.txt"
printf '%s\n' '  1 14abcdef' ' 12 400f9a' ' 13 400f9c' ' 14 400f9b' ' 15 401520' ' 16 401521' > "$FREQUENCY_INPUT" || exit 1
FREQUENCY_MATCH=$(awk '$1 == 14 || $1 == 15 { print $2 }' "$FREQUENCY_INPUT" | tr '\n' ' ')
if [ "$FREQUENCY_MATCH" != "400f9b 401520 " ]; then
        echo "FAIL: ARC4 frequency filter accepted a wrong call count" >&2
        exit 1
fi
FREQUENCY_MATCH=$(awk '$1 == 12 { print $2 }' "$FREQUENCY_INPUT" | tr '\n' ' ')
if [ "$FREQUENCY_MATCH" != "400f9a " ]; then
        echo "FAIL: ARC4 hardening fallback filter accepted a wrong call count" >&2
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

# The script path is data, not a printf format string.
SPECIAL_HELP_SCRIPT="$TEST_TMP/unshc%stest.sh"
ln -s -- "$SCRIPT" "$SPECIAL_HELP_SCRIPT" || exit 1
if ! "$SPECIAL_HELP_SCRIPT" --help >"$TEST_TMP/special-name-help.out" 2>&1; then
        echo "FAIL: --help failed when the script path contained a percent sign" >&2
        exit 1
fi
if ! grep -Fq "[*] Usage : $SPECIAL_HELP_SCRIPT [OPTIONS]" "$TEST_TMP/special-name-help.out"; then
        echo "FAIL: --help did not preserve percent characters in the script path" >&2
        cat "$TEST_TMP/special-name-help.out" >&2
        exit 1
fi

# Hostile option text is data for the manual parser, never evaluated:
# command substitution, quotes and backticks in a value execute nothing.
PARSER_MARKER="$TEST_TMP/parser command injection marker"
PARSER_PAYLOAD="\$(touch \"$PARSER_MARKER\")'\`touch \"$PARSER_MARKER\"\`"
if ! GETOPT_COMPATIBLE=1 POSIXLY_CORRECT=1 "$SCRIPT" --outputfile "$PARSER_PAYLOAD" --help \
        >"$TEST_TMP/parser-injection.out" 2>&1; then
        cat "$TEST_TMP/parser-injection.out" >&2
        echo "FAIL: hostile option text broke the command-line parser" >&2
        exit 1
fi
if [ -e "$PARSER_MARKER" ]; then
        echo "FAIL: option text was evaluated as a command" >&2
        exit 1
fi

if "$SCRIPT" --definitely-invalid "$INPUT" >"$TEST_TMP/invalid.out" 2>&1; then
        echo "FAIL: unknown option was accepted" >&2
        exit 1
fi

if "$SCRIPT" -- "$INPUT" "$INPUT" >"$TEST_TMP/extra-positional.out" 2>&1; then
        echo "FAIL: extra positional input after -- was accepted" >&2
        exit 1
fi
if ! grep -Fq "Unexpected extra argument: [$INPUT]" "$TEST_TMP/extra-positional.out"; then
        echo "FAIL: extra positional input after -- produced the wrong diagnostic" >&2
        cat "$TEST_TMP/extra-positional.out" >&2
        exit 1
fi

EXTRA_INPUT="$TEST_TMP/second positional input"
if "$SCRIPT" "$INPUT" -- "$EXTRA_INPUT" >"$TEST_TMP/extra-after-input.out" 2>&1; then
        echo "FAIL: an extra positional input after an existing input was accepted" >&2
        exit 1
fi
if ! grep -Fq "Unexpected extra argument: [$EXTRA_INPUT]" "$TEST_TMP/extra-after-input.out"; then
        echo "FAIL: extra positional input after an existing input was not identified correctly" >&2
        cat "$TEST_TMP/extra-after-input.out" >&2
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

# Required option values must not silently fall back to defaults when empty.
for empty_option in --arc4 --dumpfile --stringfile --outputfile; do
        empty_option_log="$TEST_TMP/empty-${empty_option#--}.out"
        if "$SCRIPT" "$empty_option" "" "$INPUT" >"$empty_option_log" 2>&1; then
                echo "FAIL: empty value for $empty_option was accepted" >&2
                exit 1
        fi
        if ! grep -Fq "Empty value for option: [$empty_option]" "$empty_option_log"; then
                echo "FAIL: empty value for $empty_option produced the wrong diagnostic" >&2
                cat "$empty_option_log" >&2
                exit 1
        fi
done

# CLI contract matrix for the manual parser: exit 2 for usage
# errors with usage on stderr and no banner on stdout; exit 0 for help
# and version with the banner on stdout; permutation and --opt=value
# preserved; long-option abbreviation and repeated value options rejected.
CLI_OUT="$TEST_TMP/cli.out"
CLI_ERR="$TEST_TMP/cli.err"
run_cli() {
        timeout 15 "$SCRIPT" "$@" >"$CLI_OUT" 2>"$CLI_ERR"
        CLI_STATUS=$?
}
expect_usage_error() {
        local label=$1 diagnostic=$2
        if [ "$CLI_STATUS" -ne 2 ]; then
                echo "FAIL: $label exited $CLI_STATUS, expected usage error 2" >&2
                cat "$CLI_OUT" "$CLI_ERR" >&2
                exit 1
        fi
        if [ -s "$CLI_OUT" ]; then
                echo "FAIL: $label printed to stdout on a usage error" >&2
                cat "$CLI_OUT" >&2
                exit 1
        fi
        if ! grep -Fq "$diagnostic" "$CLI_ERR" || ! grep -Fq 'Usage :' "$CLI_ERR"; then
                echo "FAIL: $label did not print its diagnostic and usage to stderr" >&2
                cat "$CLI_ERR" >&2
                exit 1
        fi
}

run_cli
expect_usage_error "no arguments" "Missing input file"
run_cli -o "$TEST_TMP/never-created.sh"
expect_usage_error "options without input" "Missing input file"
run_cli --definitely-invalid "$INPUT"
expect_usage_error "unknown long option" "Unknown option: [--definitely-invalid]"
run_cli -x "$INPUT"
expect_usage_error "unknown short option" "Unknown option: [-x]"
run_cli --out "$TEST_TMP/never-created.sh" "$INPUT"
expect_usage_error "abbreviated long option" "Unknown option: [--out]"
run_cli -o
expect_usage_error "missing short option value" "Missing value for option: [-o]"
run_cli --outputfile
expect_usage_error "missing long option value" "Missing value for option: [--outputfile]"
run_cli -o "$TEST_TMP/a.sh" --outputfile "$TEST_TMP/b.sh" "$INPUT"
expect_usage_error "repeated output option" "Repeated option: [--outputfile]"
run_cli --arc4 400f9b -a 400f9c "$INPUT"
expect_usage_error "repeated arc4 option" "Repeated option: [-a]"
run_cli --arc4 not-hex "$INPUT"
expect_usage_error "invalid arc4 offset" "Invalid ARC4 offset"
run_cli "$INPUT" "$INPUT"
expect_usage_error "extra positional argument" "Unexpected extra argument:"

run_cli -h
if [ "$CLI_STATUS" -ne 0 ] || [ -s "$CLI_ERR" ] ||
        ! grep -Fq 'Usage :' "$CLI_OUT" ||
        ! grep -Fq 'UnSHc - SHc Script Decryptor' "$CLI_OUT"; then
        echo "FAIL: -h did not print banner and usage to stdout with exit 0" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
run_cli --version
if [ "$CLI_STATUS" -ne 0 ] || [ -s "$CLI_ERR" ] ||
        ! grep -Eq '^UnSHc [0-9]' "$CLI_OUT"; then
        echo "FAIL: --version did not print only a version line with exit 0" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
# Grouped short options and an attached value parse; help wins over
# extra operands, as it did under GNU getopt permutation.
run_cli -ha 400f9b extra-one extra-two
if [ "$CLI_STATUS" -ne 0 ] || ! grep -Fq 'Usage :' "$CLI_OUT"; then
        echo "FAIL: grouped -ha with extra operands did not print help" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
run_cli "-o$TEST_TMP/never-created.sh" --help
if [ "$CLI_STATUS" -ne 0 ] || [ -e "$TEST_TMP/never-created.sh" ]; then
        echo "FAIL: attached short option value was not parsed before --help" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
# A value that looks like an option is still the option's value.
run_cli --outputfile -x --help
if [ "$CLI_STATUS" -ne 0 ] || ! grep -Fq 'Usage :' "$CLI_OUT"; then
        echo "FAIL: option-like value was not taken as a value" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
# Control characters in a user-supplied name are escaped in diagnostics,
# never echoed raw to the terminal or a log.
run_cli "$(printf 'bad\nname.sh.x')"
if [ "$CLI_STATUS" -ne 1 ] || ! grep -Fq '[bad\x0aname.sh.x]' "$CLI_ERR"; then
        echo "FAIL: newline in input name was not escaped in the diagnostic" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi
run_cli "$(printf '\033[31mred.sh.x')"
if [ "$CLI_STATUS" -ne 1 ] || ! grep -Fq '[\x1b[31mred.sh.x]' "$CLI_ERR"; then
        echo "FAIL: ANSI escape in input name was not escaped in the diagnostic" >&2
        cat "$CLI_OUT" "$CLI_ERR" >&2
        exit 1
fi

if "$SCRIPT" --arc4 '00000000000000000' "$INPUT" >"$TEST_TMP/oversized-offset.out" 2>&1; then
        echo "FAIL: oversized ARC4 offset was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Invalid ARC4 offset' "$TEST_TMP/oversized-offset.out"; then
        echo "FAIL: oversized ARC4 offset did not produce the expected diagnostic" >&2
        exit 1
fi

# Functional regression fixture: a real SHc 3.8.9b binary.
FIXTURE="$ROOT/tests/fixtures/legacy-3.8.9b.sh.x"
FIXTURE_COPY="$TEST_TMP/sample binary.sh.x"
OUTPUT="$TEST_TMP/recovered source.sh"
cp -- "$FIXTURE" "$FIXTURE_COPY" || exit 1

# An input filename beginning with '-' is valid after the option terminator.
LEADING_DASH_INPUT="$TEST_TMP/-sample binary.sh.x"
LEADING_DASH_INPUT_OUTPUT="$TEST_TMP/recovered from leading-dash input.sh"
cp -- "$FIXTURE" "$LEADING_DASH_INPUT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" --outputfile "$LEADING_DASH_INPUT_OUTPUT" -- "-sample binary.sh.x"
) >"$TEST_TMP/leading-dash-input.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-input.out" >&2
        echo "FAIL: input filename beginning with '-' was rejected after --" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$LEADING_DASH_INPUT_OUTPUT"; then
        echo "FAIL: leading-dash input filename recovered incorrect source" >&2
        exit 1
fi

# The manual parser must preserve literal single quotes in input paths.
QUOTED_INPUT="$TEST_TMP/sample 'quoted'.sh.x"
QUOTED_OUTPUT="$TEST_TMP/recovered from quoted input.sh"
cp -- "$FIXTURE" "$QUOTED_INPUT" || exit 1
if ! "$SCRIPT" "$QUOTED_INPUT" --outputfile "$QUOTED_OUTPUT" \
        >"$TEST_TMP/quoted-input.out" 2>&1; then
        cat "$TEST_TMP/quoted-input.out" >&2
        echo "FAIL: input filename containing a single quote was not preserved" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$QUOTED_OUTPUT"; then
        echo "FAIL: single-quoted input filename recovered incorrect source" >&2
        exit 1
fi

if ! "$SCRIPT" "$FIXTURE_COPY" --outputfile "$OUTPUT" >"$TEST_TMP/decrypt.out" 2>&1; then
        cat "$TEST_TMP/decrypt.out" >&2
        echo "FAIL: decryption of the bundled SHc fixture failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$OUTPUT"; then
        echo "FAIL: recovered source does not contain expected fixture text" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$OUTPUT"; then
        echo "FAIL: recovered source differs from the original fixture byte-for-byte" >&2
        exit 1
fi
if ! cmp -s "$FIXTURE" "$FIXTURE_COPY"; then
        echo "FAIL: input fixture was modified" >&2
        exit 1
fi

# The documented default output name must remove only the .sh.x suffix.
DEFAULT_INPUT="$TEST_TMP/default output name.sh.x"
DEFAULT_OUTPUT="$TEST_TMP/default output name.sh"
cp -- "$FIXTURE" "$DEFAULT_INPUT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "default output name.sh.x"
) >"$TEST_TMP/default-output-name.out" 2>&1; then
        cat "$TEST_TMP/default-output-name.out" >&2
        echo "FAIL: recovery without --outputfile failed" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$DEFAULT_OUTPUT"; then
        echo "FAIL: default output name or recovered source was incorrect" >&2
        exit 1
fi

# User-supplied dump files must survive cleanup, even when their paths contain spaces.
USER_DUMP="$TEST_TMP/user supplied dump.txt"
USER_STRINGS="$TEST_TMP/user supplied strings.txt"
USER_DUMP_OUTPUT="$TEST_TMP/recovered from supplied dumps.sh"
objdump -D "$FIXTURE_COPY" > "$USER_DUMP" || exit 1
objdump -s "$FIXTURE_COPY" > "$USER_STRINGS" || exit 1
USER_DUMP_BACKUP="$TEST_TMP/original user dump.txt"
USER_STRINGS_BACKUP="$TEST_TMP/original user strings.txt"
cp -- "$USER_DUMP" "$USER_DUMP_BACKUP" || exit 1
cp -- "$USER_STRINGS" "$USER_STRINGS_BACKUP" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$USER_DUMP_OUTPUT" >"$TEST_TMP/supplied-dumps.out" 2>&1; then
        cat "$TEST_TMP/supplied-dumps.out" >&2
        echo "FAIL: decryption using supplied dump files failed" >&2
        exit 1
fi
if ! cmp -s "$USER_DUMP_BACKUP" "$USER_DUMP" ||
        ! cmp -s "$USER_STRINGS_BACKUP" "$USER_STRINGS"; then
        echo "FAIL: user-supplied dump files were modified or removed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$USER_DUMP_OUTPUT"; then
        echo "FAIL: supplied-dump recovery lacks expected source text" >&2
        exit 1
fi

# POSIXLY_CORRECT must not break the documented option-after-input syntax.
POSIX_OUTPUT="$TEST_TMP/recovered with POSIXLY_CORRECT.sh"
if ! POSIXLY_CORRECT=1 "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$POSIX_OUTPUT" \
        >"$TEST_TMP/posixly-correct.out" 2>&1; then
        cat "$TEST_TMP/posixly-correct.out" >&2
        echo "FAIL: POSIXLY_CORRECT changed the documented CLI argument order" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$POSIX_OUTPUT"; then
        echo "FAIL: POSIXLY_CORRECT run recovered incorrect source" >&2
        exit 1
fi

# User-supplied dump paths beginning with '-' must not be parsed as grep options.
LEADING_DASH_DUMP="$TEST_TMP/-user dump.txt"
LEADING_DASH_STRINGS="$TEST_TMP/-user strings.txt"
LEADING_DASH_DUMP_OUTPUT="$TEST_TMP/recovered from leading-dash dumps.sh"
cp -- "$USER_DUMP" "$LEADING_DASH_DUMP" || exit 1
cp -- "$USER_STRINGS" "$LEADING_DASH_STRINGS" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "$FIXTURE_COPY" --dumpfile="-user dump.txt" \
                        --stringfile="-user strings.txt" \
                        --outputfile="$LEADING_DASH_DUMP_OUTPUT"
) >"$TEST_TMP/leading-dash-dumps.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-dumps.out" >&2
        echo "FAIL: supplied dump paths beginning with '-' were rejected" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$LEADING_DASH_DUMP_OUTPUT"; then
        echo "FAIL: leading-dash supplied dumps recovered incorrect source" >&2
        exit 1
fi

# An output path beginning with '-' must be treated as a path, not an mktemp option.
LEADING_DASH_OUTPUT="$TEST_TMP/-recovered source.sh"
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" \
                        --stringfile "$USER_STRINGS" --outputfile=-recovered\ source.sh
) >"$TEST_TMP/leading-dash-output.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-output.out" >&2
        echo "FAIL: output path beginning with '-' was rejected" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$LEADING_DASH_OUTPUT"; then
        echo "FAIL: leading-dash output path recovered incorrect source" >&2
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

# Uppercase disassembly mnemonics and hexadecimal operands must be parsed too.
UPPER_DUMP="$TEST_TMP/uppercase disassembly.txt"
UPPER_DUMP_OUTPUT="$TEST_TMP/recovered from uppercase disassembly.sh"
tr '[:lower:]' '[:upper:]' < "$USER_DUMP" > "$UPPER_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$UPPER_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$UPPER_DUMP_OUTPUT" \
        >"$TEST_TMP/uppercase-disassembly.out" 2>&1; then
        cat "$TEST_TMP/uppercase-disassembly.out" >&2
        echo "FAIL: recovery using uppercase disassembly failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_DUMP_OUTPUT"; then
        echo "FAIL: uppercase disassembly recovered incorrect source" >&2
        exit 1
fi

# Ordered ARC4 operands must remain guarded by the two runtime integrity checks.
# Repoint the final check buffer at the preceding test buffer without changing
# the candidate count; extraction must not emit a recovered file.
CALL_PATTERN="(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?${ARC4_OFFSET}([^[:xdigit:]]|$)"
for context in 2 3 4 5 6 7 8 9; do
        mapfile -t ARC4_ADDRS < <(
                grep -iB "$context" -E "$CALL_PATTERN" "$USER_DUMP" |
                        grep -ivE "$CALL_PATTERN" |
                        grep -Eio "0x[[:xdigit:]]{6,}" |
                        tr "[:upper:]" "[:lower:]"
        )
        if [ "${#ARC4_ADDRS[@]}" -eq 14 ]; then
                break
        fi
done
SIZE_CONTEXT=""
for context in 2 3 4 5 6 7 8 9; do
        mapfile -t ARC4_SIZES < <(
                grep -iB "$context" -E "$CALL_PATTERN" "$USER_DUMP" |
                        grep -ivE "$CALL_PATTERN" |
                        grep -Eio "0[xX][[:xdigit:]]+([,]|$)" |
                        grep -Eio "0[xX][[:xdigit:]]+" |
                        grep -Eiv "0[xX][[:xdigit:]]{6,}" |
                        tr "[:upper:]" "[:lower:]"
        )
        if [ "${#ARC4_SIZES[@]}" -eq 14 ]; then
                SIZE_CONTEXT=$context
                break
        fi
done
if [ "${#ARC4_ADDRS[@]}" -ne 14 ] || [ "${#ARC4_SIZES[@]}" -ne 14 ]; then
        echo "FAIL: unable to reproduce the 14 ordered ARC4 argument candidates" >&2
        exit 1
fi

CORRUPT_ADDR_DUMP="$TEST_TMP/corrupted final ARC4 address.txt"
CORRUPT_ADDR_OUTPUT="$TEST_TMP/no output after corrupted final address.sh"
if ! awk -v old="${ARC4_ADDRS[13]}" -v new="${ARC4_ADDRS[12]}" '
        BEGIN { old = tolower(old); new = tolower(new) }
        {
                if (!changed && index(tolower($0), old)) {
                        sub(old, new, $0)
                        changed = 1
                }
                print
        }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$CORRUPT_ADDR_DUMP"; then
        echo "FAIL: could not construct the corrupted ARC4 address fixture" >&2
        exit 1
fi
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CORRUPT_ADDR_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CORRUPT_ADDR_OUTPUT" \
        >"$TEST_TMP/corrupted-address.out" 2>&1; then
        echo "FAIL: corrupted final ARC4 address passed both integrity checks" >&2
        exit 1
fi
if [ -e "$CORRUPT_ADDR_OUTPUT" ] ||
        ! grep -Fq 'Decrypted source integrity check failed.' "$TEST_TMP/corrupted-address.out"; then
        cat "$TEST_TMP/corrupted-address.out" >&2
        echo "FAIL: corrupted ARC4 address did not fail safely at source integrity validation" >&2
        exit 1
fi
if compgen -G "${CORRUPT_ADDR_OUTPUT}.tmp.*" >/dev/null; then
        echo "FAIL: corrupted ARC4 address left a temporary output file" >&2
        exit 1
fi

# The text buffer is the twelfth ARC4 argument. Replacing its size with opts_z
# (the eleventh argument) shifts the RC4 stream and must fail the second check.
CORRUPT_SIZE_DUMP="$TEST_TMP/corrupted text size.txt"
CORRUPT_SIZE_OUTPUT="$TEST_TMP/no output after corrupted text size.sh"
if [ "${ARC4_SIZES[10]}" = "${ARC4_SIZES[11]}" ]; then
        echo "FAIL: fixture cannot distinguish opts_z from text_z" >&2
        exit 1
fi
ARC4_SIZE_CONTEXT="$TEST_TMP/ARC4 size context.txt"
grep -iB "$SIZE_CONTEXT" -E "$CALL_PATTERN" "$USER_DUMP" |
        grep -ivE "$CALL_PATTERN" > "$ARC4_SIZE_CONTEXT" || exit 1
TEXT_SIZE_LINE=$(awk '
        {
                rest = $0
                while (match(rest, /0[xX][[:xdigit:]]+([,]|$)/)) {
                        token = substr(rest, RSTART, RLENGTH)
                        value = token
                        sub(/,$/, "", value)
                        if (length(value) - 2 < 6) {
                                seen++
                                if (seen == 12) {
                                        print $0
                                        exit
                                }
                        }
                        rest = substr(rest, RSTART + RLENGTH)
                }
        }
' "$ARC4_SIZE_CONTEXT")
if [ -z "$TEXT_SIZE_LINE" ] || [ "$(grep -Fxc -- "$TEXT_SIZE_LINE" "$USER_DUMP")" -ne 1 ]; then
        echo "FAIL: could not identify a unique text-size instruction in the ARC4 context" >&2
        exit 1
fi
if ! awk -v target_line="$TEXT_SIZE_LINE" -v old="${ARC4_SIZES[11]}" \
        -v replacement="${ARC4_SIZES[10]}" '
        BEGIN { old = tolower(old) }
        !changed && $0 == target_line {
                rest = $0
                output = ""
                while (match(rest, /0[xX][[:xdigit:]]+([,]|$)/)) {
                        prefix = substr(rest, 1, RSTART - 1)
                        token = substr(rest, RSTART, RLENGTH)
                        value = token
                        sub(/,$/, "", value)
                        if (tolower(value) == old) {
                                suffix = (substr(token, length(token), 1) == "," ? "," : "")
                                token = replacement suffix
                                changed = 1
                        }
                        output = output prefix token
                        rest = substr(rest, RSTART + RLENGTH)
                }
                print output rest
                next
        }
        { print }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$CORRUPT_SIZE_DUMP"; then
        echo "FAIL: could not construct the corrupted text-size fixture" >&2
        exit 1
fi
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CORRUPT_SIZE_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CORRUPT_SIZE_OUTPUT" \
        >"$TEST_TMP/corrupted-size.out" 2>&1; then
        echo "FAIL: corrupted text size passed both integrity checks" >&2
        exit 1
fi
if [ -e "$CORRUPT_SIZE_OUTPUT" ] ||
        ! grep -Fq 'Decrypted source integrity check failed.' "$TEST_TMP/corrupted-size.out"; then
        cat "$TEST_TMP/corrupted-size.out" >&2
        echo "FAIL: corrupted text size did not fail safely at source integrity validation" >&2
        exit 1
fi
if compgen -G "${CORRUPT_SIZE_OUTPUT}.tmp.*" >/dev/null; then
        echo "FAIL: corrupted text size left a temporary output file" >&2
        exit 1
fi

# The "call" substring inside "syscall" is not a function-call mnemonic.
SYSCALL_DUMP="$TEST_TMP/syscall mnemonic disassembly.txt"
SYSCALL_OUTPUT="$TEST_TMP/recovered with syscall decoys.sh"
{
        for ((n = 0; n < 14; n++)); do
                printf '  %06x: syscall 0x000001\n' "$((0x200000 + n))"
        done
        cat "$USER_DUMP"
} > "$SYSCALL_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$SYSCALL_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$SYSCALL_OUTPUT" \
        >"$TEST_TMP/syscall-decoys.out" 2>&1; then
        cat "$TEST_TMP/syscall-decoys.out" >&2
        echo "FAIL: syscall decoys interfered with ARC4 call detection" >&2
        exit 1
fi
if grep -Fq 'ARC4 address call candidate : [0x000001]' "$TEST_TMP/syscall-decoys.out"; then
        echo "FAIL: syscall mnemonic was misidentified as a call instruction" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$SYSCALL_OUTPUT"; then
        echo "FAIL: syscall-decoy disassembly recovered incorrect source" >&2
        exit 1
fi

# ARC4 call annotations may contain unrelated hexadecimal symbol offsets.
# Only the first hexadecimal operand after the call mnemonic is its target.
ANNOTATED_DUMP="$TEST_TMP/call annotation offsets.txt"
ANNOTATED_OUTPUT="$TEST_TMP/recovered from annotated calls.sh"
sed -E "/call.*${ARC4_OFFSET}/ s/$/ <arc4+0xffffff>/" "$USER_DUMP" > "$ANNOTATED_DUMP" || exit 1
if [ "$(grep -cF '<arc4+0xffffff>' "$ANNOTATED_DUMP")" -ne 14 ]; then
        echo "FAIL: did not annotate all 14 ARC4 call instructions" >&2
        exit 1
fi
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$ANNOTATED_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$ANNOTATED_OUTPUT" \
        >"$TEST_TMP/annotated-calls.out" 2>&1; then
        cat "$TEST_TMP/annotated-calls.out" >&2
        echo "FAIL: recovery with hexadecimal call annotations failed" >&2
        exit 1
fi
if ! grep -Fq "ARC4 address call candidate : [0x${ARC4_OFFSET}]" "$TEST_TMP/annotated-calls.out" ||
        [ "$(grep -c 'ARC4 address call candidate' "$TEST_TMP/annotated-calls.out")" -ne 1 ]; then
        cat "$TEST_TMP/annotated-calls.out" >&2
        echo "FAIL: parser treated a hexadecimal symbol offset as the ARC4 call target" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$ANNOTATED_OUTPUT"; then
        echo "FAIL: annotated call disassembly recovered incorrect source" >&2
        exit 1
fi

# A longer call target sharing the ARC4 address as a prefix is not an ARC4 call.
PREFIX_DUMP="$TEST_TMP/prefix-collision disassembly.txt"
PREFIX_OUTPUT="$TEST_TMP/recovered after prefix collision.sh"
{
        printf '  000000: mov DWORD PTR [rsp+0x4],0x10\n'
        printf '  000001: mov edi,0xdead00\n'
        printf '  000002: call %sf\n' "$ARC4_OFFSET"
        cat "$USER_DUMP"
} > "$PREFIX_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$PREFIX_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$PREFIX_OUTPUT" \
        >"$TEST_TMP/prefix-collision.out" 2>&1; then
        cat "$TEST_TMP/prefix-collision.out" >&2
        echo "FAIL: prefix-collision call confused ARC4 argument extraction" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$PREFIX_OUTPUT"; then
        echo "FAIL: prefix-collision disassembly recovered incorrect source" >&2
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

# A failed high-address ARC4 candidate must not hide a later valid candidate.
FALLBACK_DUMP="$TEST_TMP/decoy candidate before valid disassembly.txt"
FALLBACK_OUTPUT="$TEST_TMP/recovered after decoy candidate.sh"
{
        for ((n = 0; n < 14; n++)); do
                if [ "$n" -lt 3 ]; then
                        DECOY_ADDR=${ARC4_ADDRS[$n]}
                        DECOY_SIZE=${ARC4_SIZES[$n]}
                else
                        DECOY_ADDR=0xdead00
                        DECOY_SIZE=0x10
                fi
                printf '  %06x: mov DWORD PTR [rsp+0x4],%s\n' \
                        "$((0x100000 + n * 3))" "$DECOY_SIZE"
                printf '  %06x: mov edi,%s\n' "$((0x100001 + n * 3))" "$DECOY_ADDR"
                printf '  %06x: call 0xffffff\n' "$((0x100002 + n * 3))"
        done
        cat "$USER_DUMP"
} > "$FALLBACK_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$FALLBACK_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$FALLBACK_OUTPUT" \
        >"$TEST_TMP/decoy-fallback.out" 2>&1; then
        cat "$TEST_TMP/decoy-fallback.out" >&2
        echo "FAIL: parser did not continue after a failed ARC4 candidate" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$FALLBACK_OUTPUT"; then
        echo "FAIL: fallback ARC4 candidate recovered incorrect source" >&2
        exit 1
fi

# An operand containing the call target is not itself a call instruction.
CALLADDR_OPERAND_DUMP="$TEST_TMP/call-address-as-operand.txt"
CALLADDR_OPERAND_OUTPUT="$TEST_TMP/no output for call-address operands.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov edi,0x${ARC4_OFFSET}" "$USER_DUMP" > "$CALLADDR_OPERAND_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CALLADDR_OPERAND_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CALLADDR_OPERAND_OUTPUT" \
        >"$TEST_TMP/call-address-operands.out" 2>&1; then
        echo "FAIL: operand values matching the ARC4 target were silently discarded" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$TEST_TMP/call-address-operands.out"; then
        echo "FAIL: ARC4 target-valued operands were not counted as address candidates" >&2
        cat "$TEST_TMP/call-address-operands.out" >&2
        exit 1
fi
if [ -e "$CALLADDR_OPERAND_OUTPUT" ]; then
        echo "FAIL: ambiguous call-target operands left an output file" >&2
        exit 1
fi

# Extra address operands in a call's context must be rejected as ambiguous.
AMBIGUOUS_ADDR_DUMP="$TEST_TMP/ambiguous ARC4 addresses.txt"
AMBIGUOUS_ADDR_OUTPUT="$TEST_TMP/no output for ambiguous addresses.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov edi,0xdead00" "$USER_DUMP" > "$AMBIGUOUS_ADDR_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$AMBIGUOUS_ADDR_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$AMBIGUOUS_ADDR_OUTPUT" \
        >"$TEST_TMP/ambiguous-addresses.out" 2>&1; then
        echo "FAIL: ambiguous ARC4 argument addresses were accepted" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$TEST_TMP/ambiguous-addresses.out"; then
        echo "FAIL: ambiguous ARC4 addresses did not trigger the expected guard" >&2
        cat "$TEST_TMP/ambiguous-addresses.out" >&2
        exit 1
fi
if [ -e "$AMBIGUOUS_ADDR_OUTPUT" ]; then
        echo "FAIL: ambiguous ARC4 addresses left an output file" >&2
        exit 1
fi

# Extra size immediates must be rejected independently of address extraction.
AMBIGUOUS_SIZE_DUMP="$TEST_TMP/ambiguous ARC4 sizes.txt"
AMBIGUOUS_SIZE_OUTPUT="$TEST_TMP/no output for ambiguous sizes.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov DWORD PTR [rsp+0x4],0x20" "$USER_DUMP" > "$AMBIGUOUS_SIZE_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$AMBIGUOUS_SIZE_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$AMBIGUOUS_SIZE_OUTPUT" \
        >"$TEST_TMP/ambiguous-sizes.out" 2>&1; then
        echo "FAIL: ambiguous ARC4 argument sizes were accepted" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument sizes: more than 14 candidates.' "$TEST_TMP/ambiguous-sizes.out"; then
        echo "FAIL: ambiguous ARC4 sizes did not trigger the expected guard" >&2
        cat "$TEST_TMP/ambiguous-sizes.out" >&2
        exit 1
fi
if [ -e "$AMBIGUOUS_SIZE_OUTPUT" ]; then
        echo "FAIL: ambiguous ARC4 sizes left an output file" >&2
        exit 1
fi

# Malformed string data must be rejected before any output is installed.
BAD_STRINGS="$TEST_TMP/malformed strings.txt"
BAD_OUTPUT="$TEST_TMP/should not exist.sh"
printf 'not an objdump string dump\n' > "$BAD_STRINGS" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$BAD_STRINGS" \
        --outputfile "$BAD_OUTPUT" >"$TEST_TMP/malformed.out" 2>&1; then
        echo "FAIL: malformed string dump was accepted" >&2
        exit 1
fi
if [ -e "$BAD_OUTPUT" ]; then
        echo "FAIL: malformed input left a partial output file" >&2
        exit 1
fi
if ! grep -Fq "Extracted ARC4 argument data is incomplete or malformed in string dump: [$BAD_STRINGS]" "$TEST_TMP/malformed.out"; then
        echo "FAIL: malformed dump did not reach the expected parser validation" >&2
        cat "$TEST_TMP/malformed.out" >&2
        exit 1
fi

# Malformed disassembly must fail cleanly before creating an output file.
BAD_DUMP="$TEST_TMP/malformed disassembly.txt"
BAD_DUMP_OUTPUT="$TEST_TMP/no output from malformed disassembly.sh"
printf 'not an objdump disassembly\n' > "$BAD_DUMP" || exit 1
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
if ! grep -Fq 'Unsupported ARC4 call count 0 for address [0x000000]' "$TEST_TMP/bad-disassembly.out"; then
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

# Existing symlinks, including dangling symlinks, must never be replaced.
SYMLINK_TARGET="$TEST_TMP/symlink target.txt"
SYMLINK_OUTPUT="$TEST_TMP/symlink output.sh"
printf 'preserve symlink target\n' > "$SYMLINK_TARGET" || exit 1
ln -s -- "$SYMLINK_TARGET" "$SYMLINK_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$SYMLINK_OUTPUT" \
        >"$TEST_TMP/symlink-overwrite.out" 2>&1; then
        echo "FAIL: existing output symlink was replaced" >&2
        exit 1
fi
if [ ! -L "$SYMLINK_OUTPUT" ] ||
        [ "$(cat "$SYMLINK_TARGET")" != "preserve symlink target" ]; then
        echo "FAIL: output symlink or its target was modified" >&2
        exit 1
fi

DANGLING_SYMLINK_OUTPUT="$TEST_TMP/dangling output.sh"
DANGLING_SYMLINK_TARGET="$TEST_TMP/missing symlink target"
ln -s -- "$DANGLING_SYMLINK_TARGET" "$DANGLING_SYMLINK_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$DANGLING_SYMLINK_OUTPUT" \
        >"$TEST_TMP/dangling-symlink-overwrite.out" 2>&1; then
        echo "FAIL: dangling output symlink was replaced" >&2
        exit 1
fi
if [ ! -L "$DANGLING_SYMLINK_OUTPUT" ] || [ -e "$DANGLING_SYMLINK_TARGET" ]; then
        echo "FAIL: dangling output symlink was modified or target created" >&2
        exit 1
fi

# Resource limits: every named cap must refuse with its own diagnostic.
# Oversized input binary: sparse file one byte past the 64 MiB limit.
OVERSIZED_INPUT="$TEST_TMP/oversized input.sh.x"
truncate -s 67108865 -- "$OVERSIZED_INPUT" || exit 1
if "$SCRIPT" "$OVERSIZED_INPUT" --outputfile "$TEST_TMP/oversized.out.sh" \
        >"$TEST_TMP/oversized-input.out" 2>&1; then
        echo "FAIL: oversized input binary was accepted" >&2
        exit 1
fi
if ! grep -Fq 'input file exceeds the 67108864-byte limit' "$TEST_TMP/oversized-input.out"; then
        cat "$TEST_TMP/oversized-input.out" >&2
        echo "FAIL: oversized input did not name the input limit" >&2
        exit 1
fi

# Oversized user-supplied dump: sparse file one byte past the 256 MiB limit.
OVERSIZED_DUMP="$TEST_TMP/oversized dump.txt"
truncate -s 268435457 -- "$OVERSIZED_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$OVERSIZED_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$TEST_TMP/oversized-dump.out.sh" \
        >"$TEST_TMP/oversized-dump.out" 2>&1; then
        echo "FAIL: oversized object dump was accepted" >&2
        exit 1
fi
if ! grep -Fq 'object dump file exceeds the 268435456-byte limit' "$TEST_TMP/oversized-dump.out"; then
        cat "$TEST_TMP/oversized-dump.out" >&2
        echo "FAIL: oversized dump did not name the dump limit" >&2
        exit 1
fi

# Too many ARC4 candidates: 129 distinct targets called exactly 14 times each.
MANY_CANDIDATES_DUMP="$TEST_TMP/many candidates dump.txt"
awk 'BEGIN { for (a = 0; a < 129; a++) for (i = 0; i < 14; i++) printf " call 0x%06x\n", 4194304 + a }' \
        > "$MANY_CANDIDATES_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$MANY_CANDIDATES_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$TEST_TMP/many-candidates.out.sh" \
        >"$TEST_TMP/many-candidates.out" 2>&1; then
        echo "FAIL: more than 128 ARC4 candidates were accepted" >&2
        exit 1
fi
if ! grep -Fq 'Too many ARC4 address candidates: 129 (limit 128)' "$TEST_TMP/many-candidates.out"; then
        cat "$TEST_TMP/many-candidates.out" >&2
        echo "FAIL: candidate overflow did not name the candidate limit" >&2
        exit 1
fi

# Extracted addresses obey the same 16-hex-digit bound as the user offset.
LONG_ADDRESS_DUMP="$TEST_TMP/long address dump.txt"
awk 'BEGIN { for (i = 0; i < 14; i++) print " call 0x123456789abcdef01" }' \
        > "$LONG_ADDRESS_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$LONG_ADDRESS_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$TEST_TMP/long-address.out.sh" \
        >"$TEST_TMP/long-address.out" 2>&1; then
        echo "FAIL: 17-hex-digit ARC4 address was accepted" >&2
        exit 1
fi
if ! grep -Fq 'ARC4 address candidate exceeds 16 hexadecimal digits' "$TEST_TMP/long-address.out"; then
        cat "$TEST_TMP/long-address.out" >&2
        echo "FAIL: long address did not name the address limit" >&2
        exit 1
fi

# A process that never terminates is killed by the named timeout. A timeout
# test double enforces 1s instead of 60s so the suite stays fast; the fake
# objdump would otherwise sleep far past it.
TIMEOUT_BIN="$TEST_TMP/timeout-bin"
mkdir -- "$TIMEOUT_BIN" || exit 1
REAL_TIMEOUT=$(command -v timeout) || exit 1
cat > "$TIMEOUT_BIN/timeout" <<EOF || exit 1
#!/bin/bash
# Drop the script's -k <grace> and <seconds> arguments, enforce 1s instead.
shift 3
exec "$REAL_TIMEOUT" -k 1s 1s "\$@"
EOF
cat > "$TIMEOUT_BIN/objdump" <<'EOF' || exit 1
#!/bin/bash
sleep 30
EOF
chmod +x "$TIMEOUT_BIN/timeout" "$TIMEOUT_BIN/objdump" || exit 1
TIMEOUT_SCRIPT=$(script_with_path "$TIMEOUT_BIN:$PATH")
if "$TIMEOUT_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/timeout.out.sh" \
        >"$TEST_TMP/timeout.out" 2>&1; then
        echo "FAIL: hanging objdump was not stopped by the timeout" >&2
        exit 1
fi
if ! grep -Fq 'objdump timed out after 60s' "$TEST_TMP/timeout.out"; then
        cat "$TEST_TMP/timeout.out" >&2
        echo "FAIL: hanging objdump did not produce the timeout diagnostic" >&2
        exit 1
fi

# Distro-tests bottleneck round: the call-count scan is cached once
# per execution (not recomputed per candidate), and dump scans run
# under the named timeout. A hanging sort in the count pipeline and
# a hanging register-tracking awk must both fail by name, exit 1,
# with no output file -- never grind or accept a partial scan.
if ! grep -Fq 'CALL_COUNTS_READY=0' "$SCRIPT" ||
        ! grep -Fq 'if [ "$CALL_COUNTS_READY" -eq 0 ]; then' "$SCRIPT" ||
        ! grep -Fq 'check_scan_timeout "arc4 call-count scan"' "$SCRIPT" ||
        ! grep -Fq 'check_scan_timeout "register-tracking scan"' "$SCRIPT"; then
        echo "FAIL: call-count cache or scan timeout guard missing" >&2
        exit 1
fi
SCAN_TIMEOUT_BIN="$TEST_TMP/scan-timeout-bin"
mkdir -- "$SCAN_TIMEOUT_BIN" || exit 1
cat > "$SCAN_TIMEOUT_BIN/timeout" <<EOF || exit 1
#!/bin/bash
shift 3
exec "$REAL_TIMEOUT" -k 1s 1s "\$@"
EOF
cat > "$SCAN_TIMEOUT_BIN/sort" <<'EOF' || exit 1
#!/bin/bash
sleep 30
EOF
chmod +x "$SCAN_TIMEOUT_BIN/timeout" "$SCAN_TIMEOUT_BIN/sort" || exit 1
SCAN_TIMEOUT_SCRIPT=$(script_with_path "$SCAN_TIMEOUT_BIN:$PATH")
if "$SCAN_TIMEOUT_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/scan-timeout.out.sh" \
        >"$TEST_TMP/scan-timeout.out" 2>&1; then
        echo "FAIL: hanging call-count sort was not stopped by the timeout" >&2
        exit 1
fi
if ! grep -Fq 'arc4 call-count scan timed out after 60s' "$TEST_TMP/scan-timeout.out" ||
        [ -e "$TEST_TMP/scan-timeout.out.sh" ]; then
        cat "$TEST_TMP/scan-timeout.out" >&2
        echo "FAIL: call-count scan timeout was not named or left output" >&2
        exit 1
fi
TRACKED_TIMEOUT_BIN="$TEST_TMP/tracked-timeout-bin"
mkdir -- "$TRACKED_TIMEOUT_BIN" || exit 1
REAL_AWK=$(command -v awk) || exit 1
cat > "$TRACKED_TIMEOUT_BIN/timeout" <<EOF || exit 1
#!/bin/bash
shift 3
exec "$REAL_TIMEOUT" -k 1s 1s "\$@"
EOF
cat > "$TRACKED_TIMEOUT_BIN/awk" <<EOF || exit 1
#!/bin/bash
# Only the register-tracking program hangs; every other awk pass
# (address extraction, hex encoding) runs the real awk.
for arg in "\$@"; do
        case "\$arg" in
        *"function hexval"*"kind[r]"*) sleep 30 ;;
        esac
done
exec "$REAL_AWK" "\$@"
EOF
chmod +x "$TRACKED_TIMEOUT_BIN/timeout" "$TRACKED_TIMEOUT_BIN/awk" || exit 1
TRACKED_TIMEOUT_SCRIPT=$(script_with_path "$TRACKED_TIMEOUT_BIN:$PATH")
if "$TRACKED_TIMEOUT_SCRIPT" "$ROOT/tests/fixtures/opt-os-4.0.3-pie.sh.x" \
        --outputfile "$TEST_TMP/tracked-timeout.out.sh" \
        >"$TEST_TMP/tracked-timeout.out" 2>&1; then
        echo "FAIL: hanging register-tracking awk was not stopped by the timeout" >&2
        exit 1
fi
if ! grep -Fq 'register-tracking scan timed out after 60s' "$TEST_TMP/tracked-timeout.out" ||
        [ -e "$TEST_TMP/tracked-timeout.out.sh" ]; then
        cat "$TEST_TMP/tracked-timeout.out" >&2
        echo "FAIL: register-tracking timeout was not named or left output" >&2
        exit 1
fi

# --- Residue and honest cleanup ---

# Fake compiler factory: the generated program body comes from $2.
make_fake_gcc() {
        mkdir -- "$1" || exit 1
        cat > "$1/gcc" <<EOF || exit 1
#!/bin/bash
out=""
while [ \$# -gt 0 ]; do
        if [ "\$1" = "-o" ]; then
                out=\$2
        fi
        shift
done
cat > "\$out" <<'PROGRAM'
#!/bin/bash
$2
PROGRAM
chmod +x "\$out"
EOF
        chmod +x "$1/gcc" || exit 1
}

# Partial output on decryption failure: no final file, no temporary residue.
FAIL_DECRYPT_BIN="$TEST_TMP/fail-decrypt-bin"
make_fake_gcc "$FAIL_DECRYPT_BIN" 'echo partial-recovered-text; exit 3'
FAIL_DECRYPT_SCRIPT=$(script_with_path "$FAIL_DECRYPT_BIN:$PATH")
if "$FAIL_DECRYPT_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/fail-decrypt.out.sh" \
        >"$TEST_TMP/fail-decrypt.out" 2>&1; then
        echo "FAIL: failing decryption program was accepted" >&2
        exit 1
fi
if [ -e "$TEST_TMP/fail-decrypt.out.sh" ] ||
        compgen -G "$TEST_TMP/fail-decrypt.out.sh.tmp.*" >/dev/null; then
        echo "FAIL: partial output or temporary residue survived decryption failure" >&2
        exit 1
fi
if ! grep -Fq 'Decryption program failed with status 3' "$TEST_TMP/fail-decrypt.out" ||
        grep -Fq 'Decryption failed while writing output' "$TEST_TMP/fail-decrypt.out" ||
        grep -Fq 'integrity stage named above' "$TEST_TMP/fail-decrypt.out"; then
        cat "$TEST_TMP/fail-decrypt.out" >&2
        echo "FAIL: unknown decryption status was not named alone" >&2
        exit 1
fi

# Engine status 10 names only integrity; status 11 names only writing.
for decrypt_case in '10|integrity stage named above|Decryption failed while writing output' \
        '11|Decryption failed while writing output|integrity stage named above'; do
        DECRYPT_EXIT=${decrypt_case%%|*}
        DECRYPT_REST=${decrypt_case#*|}
        DECRYPT_WANT=${DECRYPT_REST%%|*}
        DECRYPT_REJECT=${DECRYPT_REST#*|}
        DECRYPT_BIN="$TEST_TMP/decrypt-status-$DECRYPT_EXIT-bin"
        make_fake_gcc "$DECRYPT_BIN" "echo partial-recovered-text; exit $DECRYPT_EXIT"
        DECRYPT_SCRIPT=$(script_with_path "$DECRYPT_BIN:$PATH")
        if "$DECRYPT_SCRIPT" "$FIXTURE_COPY" \
                --outputfile "$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out.sh" \
                >"$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out" 2>&1; then
                echo "FAIL: decryption status $DECRYPT_EXIT was accepted" >&2
                exit 1
        fi
        if ! grep -Fq "$DECRYPT_WANT" "$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out" ||
                grep -Fq "$DECRYPT_REJECT" "$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out" ||
                [ -e "$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out.sh" ]; then
                cat "$TEST_TMP/decrypt-status-$DECRYPT_EXIT.out" >&2
                echo "FAIL: decryption status $DECRYPT_EXIT did not name only its cause" >&2
                exit 1
        fi
done

# SIGTERM during decryption: no temporary output beside the destination and
# no private work directory left behind.
if ! command -v setsid >/dev/null 2>&1; then
        echo "FAIL: setsid is required for the signal cleanup test" >&2
        exit 1
fi
SLEEP_DECRYPT_BIN="$TEST_TMP/sleep-decrypt-bin"
make_fake_gcc "$SLEEP_DECRYPT_BIN" 'echo partial-recovered-text; sleep 30'
SIGNAL_TMP="$TEST_TMP/signal-tmp"
mkdir -- "$SIGNAL_TMP" || exit 1
SLEEP_DECRYPT_SCRIPT=$(script_with_path "$SLEEP_DECRYPT_BIN:$PATH")
setsid env TMPDIR="$SIGNAL_TMP" \
        "$SLEEP_DECRYPT_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/signal.out.sh" \
        >"$TEST_TMP/signal.out" 2>&1 &
SIGNAL_PID=$!
SIGNAL_TEMP_SEEN=0
for _ in $(seq 1 100); do
        if compgen -G "$TEST_TMP/signal.out.sh.tmp.*" >/dev/null; then
                SIGNAL_TEMP_SEEN=1
                break
        fi
        sleep 0.1
done
if [ "$SIGNAL_TEMP_SEEN" -ne 1 ]; then
        kill -KILL -- "-$SIGNAL_PID" 2>/dev/null
        cat "$TEST_TMP/signal.out" >&2
        echo "FAIL: temporary output never appeared during decryption" >&2
        exit 1
fi
kill -TERM -- "-$SIGNAL_PID" || exit 1
wait "$SIGNAL_PID"
SIGNAL_STATUS=$?
if [ "$SIGNAL_STATUS" -ne 143 ]; then
        echo "FAIL: SIGTERM during decryption exited $SIGNAL_STATUS, expected 143" >&2
        exit 1
fi
if [ -e "$TEST_TMP/signal.out.sh" ] ||
        compgen -G "$TEST_TMP/signal.out.sh.tmp.*" >/dev/null ||
        compgen -G "$SIGNAL_TMP/unshc.*" >/dev/null; then
        echo "FAIL: SIGTERM left output, temporary output, or work directory residue" >&2
        exit 1
fi

# C source generation failure is a named error, not a compiler error.
FAIL_CAT_BIN="$TEST_TMP/fail-cat-bin"
mkdir -- "$FAIL_CAT_BIN" || exit 1
printf '#!/bin/bash\nexit 1\n' > "$FAIL_CAT_BIN/cat" || exit 1
chmod +x "$FAIL_CAT_BIN/cat" || exit 1
FAIL_CAT_SCRIPT=$(script_with_path "$FAIL_CAT_BIN:$PATH")
if "$FAIL_CAT_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/fail-cat.out.sh" \
        >"$TEST_TMP/fail-cat.out" 2>&1; then
        echo "FAIL: C source generation failure was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Error generating the temporary C source' "$TEST_TMP/fail-cat.out" ||
        [ -e "$TEST_TMP/fail-cat.out.sh" ]; then
        cat "$TEST_TMP/fail-cat.out" >&2
        echo "FAIL: C generation failure was not a named error without output" >&2
        exit 1
fi

# Cleanup failure after the output exists: success with a named reservation,
# residue path reported, exit status still success.
STUCK_WORKDIR_BIN="$TEST_TMP/stuck-workdir-bin"
make_fake_gcc "$STUCK_WORKDIR_BIN" 'echo recovered-text'
# An rm double that refuses only the private work directory, so cleanup
# must report the residue. Permission tricks would not stop a root runner.
REAL_RM=$(command -v rm) || exit 1
cat > "$STUCK_WORKDIR_BIN/rm" <<EOF || exit 1
#!/bin/bash
for arg in "\$@"; do
        case "\$arg" in
                */unshc.*)
                        echo "rm: cannot remove '\$arg': Operation not permitted" >&2
                        exit 1
                        ;;
        esac
done
exec "$REAL_RM" "\$@"
EOF
chmod +x "$STUCK_WORKDIR_BIN/rm" || exit 1
STUCK_TMP="$TEST_TMP/stuck-tmp"
mkdir -- "$STUCK_TMP" || exit 1
STUCK_WORKDIR_SCRIPT=$(script_with_path "$STUCK_WORKDIR_BIN:$PATH")
if ! TMPDIR="$STUCK_TMP" \
        "$STUCK_WORKDIR_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/stuck.out.sh" \
        >"$TEST_TMP/stuck.out" 2>&1; then
        cat "$TEST_TMP/stuck.out" >&2
        echo "FAIL: cleanup failure after output creation was reported as failure" >&2
        chmod -R u+w "$STUCK_TMP" 2>/dev/null
        exit 1
fi
if [ ! -f "$TEST_TMP/stuck.out.sh" ] ||
        ! grep -Fq 'temporary directory cleanup failed, residue left at:' "$TEST_TMP/stuck.out"; then
        cat "$TEST_TMP/stuck.out" >&2
        echo "FAIL: cleanup failure did not name the residue beside a created output" >&2
        chmod -R u+w "$STUCK_TMP" 2>/dev/null
        exit 1
fi
chmod -R u+w "$STUCK_TMP" || exit 1
rm -rf -- "$STUCK_TMP" || exit 1

# A created output directory is no more open than the 0600 output file,
# even under a permissive caller umask.
if ! (umask 022 && "$SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/created/nested/out.sh" \
        >"$TEST_TMP/created-dir.out" 2>&1); then
        cat "$TEST_TMP/created-dir.out" >&2
        echo "FAIL: output into a missing directory failed" >&2
        exit 1
fi
for created_dir in "$TEST_TMP/created" "$TEST_TMP/created/nested"; do
        if [ "$(stat -c %a -- "$created_dir")" != "700" ]; then
                echo "FAIL: created output directory is not 0700: $created_dir" >&2
                exit 1
        fi
done
if [ "$(stat -c %a -- "$TEST_TMP/created/nested/out.sh")" != "600" ]; then
        echo "FAIL: output file in created directory is not 0600" >&2
        exit 1
fi

# --- Environment under control ---

# A hostile PATH in front must not divert any command: every tool is
# resolved from the fixed system PATH, so fake tools are never executed
# and the decryption still succeeds with PATH pointing only at them.
HOSTILE_BIN="$TEST_TMP/hostile-bin"
HOSTILE_MARKER="$TEST_TMP/hostile-tool-ran"
mkdir -- "$HOSTILE_BIN" || exit 1
for hostile_tool in objdump gcc grep cut rm uniq sort wc awk sed tr head \
        tail timeout stat mktemp chmod mv mkdir cat; do
        printf '#!/bin/bash\ntouch "%s"\nexit 99\n' "$HOSTILE_MARKER" \
                > "$HOSTILE_BIN/$hostile_tool" || exit 1
        chmod +x "$HOSTILE_BIN/$hostile_tool" || exit 1
done
if ! PATH="$HOSTILE_BIN" "$SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/hostile-path.out.sh" \
        >"$TEST_TMP/hostile-path.out" 2>&1; then
        cat "$TEST_TMP/hostile-path.out" >&2
        echo "FAIL: hostile PATH broke decryption" >&2
        exit 1
fi
if [ -e "$HOSTILE_MARKER" ] || [ ! -f "$TEST_TMP/hostile-path.out.sh" ]; then
        echo "FAIL: a hostile PATH tool was executed" >&2
        exit 1
fi

# Exported variables with script-internal names must not inject values:
# OUTPUTFILE, CALLADDR and BINARY from the environment change nothing.
ENV_INJECT_DIR="$TEST_TMP/env-inject"
mkdir -- "$ENV_INJECT_DIR" || exit 1
cp -- "$FIXTURE" "$ENV_INJECT_DIR/input.sh.x" || exit 1
if ! OUTPUTFILE="$TEST_TMP/injected-output.sh" CALLADDR=deadbe \
        BINARY=/nonexistent "$SCRIPT" "$ENV_INJECT_DIR/input.sh.x" \
        >"$TEST_TMP/env-inject.out" 2>&1; then
        cat "$TEST_TMP/env-inject.out" >&2
        echo "FAIL: exported variables broke decryption" >&2
        exit 1
fi
if [ -e "$TEST_TMP/injected-output.sh" ] ||
        [ ! -f "$ENV_INJECT_DIR/input.sh" ]; then
        echo "FAIL: exported OUTPUTFILE/CALLADDR/BINARY injected a value" >&2
        exit 1
fi

# LD_PRELOAD must not reach objdump, the compiler or the generated
# program: a bogus preload makes every dynamically linked process warn on
# stderr. The script's own Bash was already loaded with it (one warning,
# unavoidable from inside -- env -i territory); any child inheriting it
# would add more.
if ! LD_PRELOAD="$TEST_TMP/no-such-preload.so" "$SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/ld-preload.out.sh" \
        >"$TEST_TMP/ld-preload.out" 2>&1; then
        cat "$TEST_TMP/ld-preload.out" >&2
        echo "FAIL: LD_PRELOAD in the environment broke decryption" >&2
        exit 1
fi
if [ "$(grep -c 'cannot be preloaded' "$TEST_TMP/ld-preload.out")" -gt 1 ]; then
        cat "$TEST_TMP/ld-preload.out" >&2
        echo "FAIL: LD_PRELOAD reached a child process" >&2
        exit 1
fi

# --- Extraction does not lie or swap mid-run ---

# A user dump containing NUL/binary bytes must still yield its matches:
# grep text mode (-a) is forced, so extraction succeeds instead of a
# silent "binary file matches" with empty output.
NUL_DUMP="$TEST_TMP/nul dump.txt"
NUL_STRINGS="$TEST_TMP/nul strings.txt"
objdump -D -- "$FIXTURE_COPY" > "$NUL_DUMP" || exit 1
objdump -s -- "$FIXTURE_COPY" > "$NUL_STRINGS" || exit 1
printf '\000\001binary\000garbage\000\n' >> "$NUL_DUMP" || exit 1
printf '\000\001binary\000garbage\000\n' >> "$NUL_STRINGS" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$NUL_DUMP" \
        --stringfile "$NUL_STRINGS" \
        --outputfile "$TEST_TMP/nul-dump.out.sh" \
        >"$TEST_TMP/nul-dump.out" 2>&1; then
        cat "$TEST_TMP/nul-dump.out" >&2
        echo "FAIL: dump with NUL bytes broke extraction" >&2
        exit 1
fi
if grep -Fq 'binary file matches' "$TEST_TMP/nul-dump.out" ||
        ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$TEST_TMP/nul-dump.out.sh"; then
        cat "$TEST_TMP/nul-dump.out" >&2
        echo "FAIL: dump with NUL bytes did not extract correctly" >&2
        exit 1
fi

# A dump with no candidates at all fails with a diagnostic naming the
# dump, not a generic extraction failure.
EMPTY_DUMP="$TEST_TMP/empty dump.txt"
printf '\000\001no calls here\000\n' > "$EMPTY_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$EMPTY_DUMP" \
        --stringfile "$NUL_STRINGS" \
        --outputfile "$TEST_TMP/empty-dump.out.sh" \
        >"$TEST_TMP/empty-dump.out" 2>&1; then
        echo "FAIL: dump without candidates was accepted" >&2
        exit 1
fi
if ! grep -Fq "no arc4() call candidates extracted from object dump: [$EMPTY_DUMP]" \
        "$TEST_TMP/empty-dump.out"; then
        cat "$TEST_TMP/empty-dump.out" >&2
        echo "FAIL: empty extraction did not name the dump" >&2
        exit 1
fi

# Input and user dumps are snapshotted once: replacing all three files
# mid-run (here, from a gcc double, after extraction) cannot change
# what is decrypted. The output must still match the fixture exactly,
# and the originals must really have been swapped.
SWAP_DIR="$TEST_TMP/swap"
SWAP_BIN="$TEST_TMP/swap-bin"
mkdir -- "$SWAP_DIR" "$SWAP_BIN" || exit 1
cp -- "$FIXTURE" "$SWAP_DIR/input.sh.x" || exit 1
objdump -D -- "$SWAP_DIR/input.sh.x" > "$SWAP_DIR/dump.txt" || exit 1
objdump -s -- "$SWAP_DIR/input.sh.x" > "$SWAP_DIR/strings.txt" || exit 1
for dependency in objdump grep cut rm uniq sort wc awk sed tr head tail \
        mktemp chmod mv timeout stat mkdir cat; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$SWAP_BIN/$dependency" || exit 1
done
REAL_GCC=$(command -v gcc) || exit 1
cat > "$SWAP_BIN/gcc" <<'DOUBLE' || exit 1
#!/bin/bash
printf 'swapped garbage\n' > "$SWAP_INPUT"
printf 'swapped garbage\n' > "$SWAP_DUMP"
printf 'swapped garbage\n' > "$SWAP_STRINGS"
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
exec "$REAL_GCC" "$@"
DOUBLE
chmod +x "$SWAP_BIN/gcc" || exit 1
SWAP_SCRIPT=$(script_with_path "$SWAP_BIN")
if ! SWAP_INPUT="$SWAP_DIR/input.sh.x" SWAP_DUMP="$SWAP_DIR/dump.txt" \
        SWAP_STRINGS="$SWAP_DIR/strings.txt" REAL_GCC="$REAL_GCC" \
        "$SWAP_SCRIPT" "$SWAP_DIR/input.sh.x" \
        --dumpfile "$SWAP_DIR/dump.txt" \
        --stringfile "$SWAP_DIR/strings.txt" \
        --outputfile "$SWAP_DIR/out.sh" \
        >"$TEST_TMP/swap.out" 2>&1; then
        cat "$TEST_TMP/swap.out" >&2
        echo "FAIL: mid-run swap broke decryption" >&2
        exit 1
fi
if ! grep -Fq 'swapped garbage' "$SWAP_DIR/input.sh.x" ||
        ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$SWAP_DIR/out.sh"; then
        cat "$TEST_TMP/swap.out" >&2
        echo "FAIL: snapshot did not isolate decryption from the swap" >&2
        exit 1
fi

# --- Performance and capacity ---

# Text above the old 1 MiB cap, inside the new 16 MiB cap: point the
# twelfth ARC4 argument (text) at 2 MiB and extend its string-dump block
# with synthetic hex lines. The content cannot pass integrity (it is not
# real SHc ciphertext), but extraction, the awk \xNN encoding, C
# generation and compilation must complete in seconds -- the old
# byte-by-byte Bash loop needed minutes for this size -- and the failure
# must name the integrity stage and the hypothesis used (S7), with no
# output file left behind.
BIG_TEXT_DUMP="$TEST_TMP/big text dump.txt"
BIG_TEXT_STRINGS="$TEST_TMP/big text strings.txt"
BIG_TEXT_OUTPUT="$TEST_TMP/no output after big text.sh"
if ! awk -v target_line="$TEXT_SIZE_LINE" -v old="${ARC4_SIZES[11]}" '
        !changed && $0 == target_line {
                if (!sub(old, "0x200000")) exit 1
                changed = 1
        }
        { print }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$BIG_TEXT_DUMP"; then
        echo "FAIL: could not construct the big-text dump fixture" >&2
        exit 1
fi
TEXT_ADDR_HEX=${ARC4_ADDRS[11]#0x}
TEXT_LINE_PREFIX=" ${TEXT_ADDR_HEX:0:$((${#TEXT_ADDR_HEX} - 1))}0 "
if ! awk -v prefix="$TEXT_LINE_PREFIX" '
        !inserted && index($0, prefix) == 1 {
                print
                for (k = 0; k < 131100; k++)
                        printf " 602350 41414141 41414141 41414141 41414141  AAAAAAAAAAAAAAAA\n"
                inserted = 1
                next
        }
        { print }
        END { if (!inserted) exit 1 }
' "$USER_STRINGS" > "$BIG_TEXT_STRINGS"; then
        echo "FAIL: could not construct the big-text strings fixture" >&2
        exit 1
fi
BIG_TEXT_START=$SECONDS
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$BIG_TEXT_DUMP" \
        --stringfile "$BIG_TEXT_STRINGS" --outputfile "$BIG_TEXT_OUTPUT" \
        >"$TEST_TMP/big-text.out" 2>&1; then
        echo "FAIL: synthetic big text passed integrity" >&2
        exit 1
fi
BIG_TEXT_ELAPSED=$((SECONDS - BIG_TEXT_START))
if [ "$BIG_TEXT_ELAPSED" -ge 30 ]; then
        cat "$TEST_TMP/big-text.out" >&2
        echo "FAIL: 2 MiB text path took ${BIG_TEXT_ELAPSED}s (limit 30s)" >&2
        exit 1
fi
if [ -e "$BIG_TEXT_OUTPUT" ] ||
        ! grep -Fq 'Decrypted source integrity check failed.' "$TEST_TMP/big-text.out" ||
        ! grep -Fq 'no alternative password or string-section hypothesis was tried' "$TEST_TMP/big-text.out"; then
        cat "$TEST_TMP/big-text.out" >&2
        echo "FAIL: big text did not fail at the named integrity stage" >&2
        exit 1
fi

# Above the 16 MiB cap the refusal names the limit and the size, and is
# fatal: no other candidate is tried behind a misleading diagnostic.
OVER_TEXT_DUMP="$TEST_TMP/over cap text dump.txt"
OVER_TEXT_OUTPUT="$TEST_TMP/no output after over cap text.sh"
if ! awk -v target_line="$TEXT_SIZE_LINE" -v old="${ARC4_SIZES[11]}" '
        !changed && $0 == target_line {
                if (!sub(old, "0x1000001")) exit 1
                changed = 1
        }
        { print }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$OVER_TEXT_DUMP"; then
        echo "FAIL: could not construct the over-cap dump fixture" >&2
        exit 1
fi
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$OVER_TEXT_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$OVER_TEXT_OUTPUT" \
        >"$TEST_TMP/over-text.out" 2>&1; then
        echo "FAIL: text above the 16 MiB cap was accepted" >&2
        exit 1
fi
if [ -e "$OVER_TEXT_OUTPUT" ] ||
        ! grep -Fq 'ARC4 argument size exceeds the 16777216-byte limit: [0x1000001] (16777217 bytes).' "$TEST_TMP/over-text.out"; then
        cat "$TEST_TMP/over-text.out" >&2
        echo "FAIL: over-cap text did not produce the named limit diagnostic" >&2
        exit 1
fi

# Short options, permutation and attached values recover the fixture:
# input first, then -d/-s with separate values and -o with attached value.
SHORT_OUTPUT="$TEST_TMP/recovered with short options.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" -d "$USER_DUMP" -s "$USER_STRINGS" \
        "-o$SHORT_OUTPUT" >"$TEST_TMP/short-options.out" 2>&1; then
        cat "$TEST_TMP/short-options.out" >&2
        echo "FAIL: short options with permutation did not recover the fixture" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$SHORT_OUTPUT"; then
        echo "FAIL: short-option recovery differs from the fixture byte-for-byte" >&2
        exit 1
fi
# -a with an attached value, after the input, using the known offset.
SHORT_ARC4_OUTPUT="$TEST_TMP/recovered with short arc4.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" "-a$ARC4_OFFSET" -d "$USER_DUMP" \
        -s "$USER_STRINGS" -o "$SHORT_ARC4_OUTPUT" \
        >"$TEST_TMP/short-arc4.out" 2>&1; then
        cat "$TEST_TMP/short-arc4.out" >&2
        echo "FAIL: attached -a offset did not recover the fixture" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$SHORT_ARC4_OUTPUT"; then
        echo "FAIL: attached -a recovery differs from the fixture byte-for-byte" >&2
        exit 1
fi

# Hostile paths are literal data: glob characters in the input name and
# newline/tab in the output name recover byte-for-byte, and the log
# escapes the control characters instead of forging lines.
GLOB_INPUT="$TEST_TMP/glob * ?.sh.x"
cp -- "$FIXTURE" "$GLOB_INPUT" || exit 1
NEWLINE_OUTPUT=$(printf '%s/recovered\nwith\ttabs.sh' "$TEST_TMP")
if ! "$SCRIPT" "$GLOB_INPUT" --dumpfile "$USER_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$NEWLINE_OUTPUT" \
        >"$TEST_TMP/hostile-paths.out" 2>&1; then
        cat "$TEST_TMP/hostile-paths.out" >&2
        echo "FAIL: glob input or newline output path was rejected" >&2
        exit 1
fi
if ! cmp -s "$ROOT/tests/fixtures/legacy.sh" "$NEWLINE_OUTPUT"; then
        echo "FAIL: hostile-path recovery differs from the fixture byte-for-byte" >&2
        exit 1
fi
if ! grep -Fq 'recovered\x0awith\x09tabs.sh' "$TEST_TMP/hostile-paths.out"; then
        echo "FAIL: newline/tab in output name were not escaped in the log" >&2
        cat "$TEST_TMP/hostile-paths.out" >&2
        exit 1
fi


# --- Closing evidence: hostile inputs, missing tools, suite size ---

# Named cases from here on; the legacy suite above is counted by its
# FAIL assertion sites in the final line instead of being renamed case by case.
NAMED_CASES=0
named_case() {
        NAMED_CASES=$((NAMED_CASES + 1))
        echo "[case] $1"
}

# Input that is a directory or a FIFO is refused by name, immediately
# (a FIFO must never block the snapshot), with no output created.
named_case "directory and FIFO input refused by name"
mkdir -- "$TEST_TMP/input-directory" || exit 1
mkfifo -- "$TEST_TMP/input-fifo" || exit 1
for bad_input in "$TEST_TMP/input-directory" "$TEST_TMP/input-fifo"; do
        if timeout 10 "$SCRIPT" "$bad_input" \
                --outputfile "$TEST_TMP/bad-input.out.sh" \
                >"$TEST_TMP/bad-input.out" 2>&1; then
                echo "FAIL: non-regular input was accepted: $bad_input" >&2
                exit 1
        fi
        if ! grep -Fq 'input file is missing, not regular, or unreadable' \
                "$TEST_TMP/bad-input.out"; then
                cat "$TEST_TMP/bad-input.out" >&2
                echo "FAIL: non-regular input lacked the named diagnostic" >&2
                exit 1
        fi
done
if [ -e "$TEST_TMP/bad-input.out.sh" ]; then
        echo "FAIL: non-regular input produced an output file" >&2
        exit 1
fi

# Empty and truncated inputs fail at dump generation, by name,
# without output or residue.
named_case "empty and truncated input fail by name"
: >"$TEST_TMP/empty.sh.x" || exit 1
head -c 100 -- "$FIXTURE" >"$TEST_TMP/truncated.sh.x" || exit 1
for bad_input in "$TEST_TMP/empty.sh.x" "$TEST_TMP/truncated.sh.x"; do
        if timeout 30 "$SCRIPT" "$bad_input" \
                --outputfile "$TEST_TMP/bad-elf.out.sh" \
                >"$TEST_TMP/bad-elf.out" 2>&1; then
                echo "FAIL: empty/truncated input was accepted: $bad_input" >&2
                exit 1
        fi
        if ! grep -Fq 'Error generating object dump' "$TEST_TMP/bad-elf.out"; then
                cat "$TEST_TMP/bad-elf.out" >&2
                echo "FAIL: empty/truncated input lacked the dump diagnostic" >&2
                exit 1
        fi
done
if [ -e "$TEST_TMP/bad-elf.out.sh" ]; then
        echo "FAIL: empty/truncated input produced an output file" >&2
        exit 1
fi

# An output whose parent path is a regular file is a named error,
# not a partial write (a merely unwritable directory is not used here:
# a root test runner would bypass the permission bits).
named_case "output under a regular-file parent refused by name"
: >"$TEST_TMP/parent-file" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$TEST_TMP/parent-file/out.sh" \
        >"$TEST_TMP/parent-file.out" 2>&1; then
        echo "FAIL: output under a regular file was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Output directory is not a directory' \
        "$TEST_TMP/parent-file.out"; then
        cat "$TEST_TMP/parent-file.out" >&2
        echo "FAIL: regular-file parent lacked the named diagnostic" >&2
        exit 1
fi

# Existence race -- the destination appears while decryption runs.
# Installation must refuse to overwrite it, preserve its content, and
# leave no temporary residue beside it.
named_case "destination appearing mid-run is preserved, never overwritten"
RACE_BIN="$TEST_TMP/race-bin"
RACE_OUTPUT="$TEST_TMP/raced-output.sh"
make_fake_gcc "$RACE_BIN" "echo raced-content > \"$RACE_OUTPUT\"; echo recovered-text"
RACE_SCRIPT=$(script_with_path "$RACE_BIN:$PATH")
if "$RACE_SCRIPT" "$FIXTURE_COPY" --outputfile "$RACE_OUTPUT" \
        >"$TEST_TMP/race.out" 2>&1; then
        echo "FAIL: mid-run destination appearance was overwritten" >&2
        exit 1
fi
if ! grep -Fq 'Unable to install output without overwriting' \
        "$TEST_TMP/race.out"; then
        cat "$TEST_TMP/race.out" >&2
        echo "FAIL: existence race lacked the named diagnostic" >&2
        exit 1
fi
if [ "$(cat -- "$RACE_OUTPUT")" != "raced-content" ]; then
        echo "FAIL: raced destination content was not preserved" >&2
        exit 1
fi
for residue in "$TEST_TMP"/raced-output.sh.tmp.*; do
        if [ -e "$residue" ]; then
                echo "FAIL: existence race left temporary residue: $residue" >&2
                exit 1
        fi
done

# A PATH without objdump, then without the compiler, is a named
# required-command error before any processing -- no silent fallback.
named_case "missing objdump and missing compiler refused by name"
NODEP_BIN="$TEST_TMP/nodep-bin"
mkdir -- "$NODEP_BIN" || exit 1
for tool_name in grep cut rm uniq sort wc awk sed tr head tail timeout \
        stat mktemp chmod mv mkdir cat; do
        ln -s "$(command -v "$tool_name")" "$NODEP_BIN/$tool_name" || exit 1
done
NODEP_SCRIPT=$(script_with_path "$NODEP_BIN")
if timeout 10 "$NODEP_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/nodep.out.sh" \
        >"$TEST_TMP/nodep.out" 2>&1; then
        echo "FAIL: missing objdump was accepted" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: objdump' "$TEST_TMP/nodep.out"; then
        cat "$TEST_TMP/nodep.out" >&2
        echo "FAIL: missing objdump lacked the named diagnostic" >&2
        exit 1
fi
ln -s "$(command -v objdump)" "$NODEP_BIN/objdump" || exit 1
if timeout 10 "$NODEP_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/nodep.out.sh" \
        >"$TEST_TMP/nodep-gcc.out" 2>&1; then
        echo "FAIL: missing compiler was accepted" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: gcc' "$TEST_TMP/nodep-gcc.out"; then
        cat "$TEST_TMP/nodep-gcc.out" >&2
        echo "FAIL: missing compiler lacked the named diagnostic" >&2
        exit 1
fi
if [ -e "$TEST_TMP/nodep.out.sh" ]; then
        echo "FAIL: missing dependency produced an output file" >&2
        exit 1
fi

# A compiler that runs and fails is a named compile error carrying
# the compiler output, with no output file left behind.
named_case "failing compiler is a named compile error"
FAILGCC_BIN="$TEST_TMP/failgcc-bin"
mkdir -- "$FAILGCC_BIN" || exit 1
printf '#!/bin/bash\necho "fake gcc: boom" >&2\nexit 1\n' \
        >"$FAILGCC_BIN/gcc" || exit 1
chmod +x "$FAILGCC_BIN/gcc" || exit 1
FAILGCC_SCRIPT=$(script_with_path "$FAILGCC_BIN:$PATH")
if "$FAILGCC_SCRIPT" "$FIXTURE_COPY" \
        --outputfile "$TEST_TMP/failgcc.out.sh" \
        >"$TEST_TMP/failgcc.out" 2>&1; then
        echo "FAIL: failing compiler was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Error compiling the temporary C source' \
        "$TEST_TMP/failgcc.out" ||
        ! grep -Fq 'fake gcc: boom' "$TEST_TMP/failgcc.out"; then
        cat "$TEST_TMP/failgcc.out" >&2
        echo "FAIL: failing compiler lacked the named diagnostic" >&2
        exit 1
fi
if [ -e "$TEST_TMP/failgcc.out.sh" ]; then
        echo "FAIL: failing compiler produced an output file" >&2
        exit 1
fi

# Modern heuristics fixtures. RIP-relative lea handling recovers
# the PIE fixture byte-for-byte; the mask signature (15th arc4 call of
# shc >= 3.9.8, identified by its stack-lea signature as the first
# call and skipped) recovers the mask and modern fixtures the same
# way. Every modern fixture must exit 0 and reproduce fixture.sh
# exactly -- never a wrong result that looks valid.
# Fixture provenance and hashes: tests/fixtures/README.md. The
# fixture binaries are never executed, only read through objdump.
for modern_fixture in pie-3.9.2.sh.x mask-3.9.8-nopie.sh.x \
        mask-4.0.2-nopie.sh.x modern-4.0.3-pie.sh.x; do
        named_case "modern fixture $modern_fixture recovered byte-for-byte"
        MODERN_OUTPUT="$TEST_TMP/$modern_fixture.out.sh"
        "$SCRIPT" "$ROOT/tests/fixtures/$modern_fixture" \
                --outputfile "$MODERN_OUTPUT" \
                >"$TEST_TMP/$modern_fixture.out" 2>&1
        MODERN_STATUS=$?
        if [ "$MODERN_STATUS" -ne 0 ]; then
                cat "$TEST_TMP/$modern_fixture.out" >&2
                echo "FAIL: modern fixture $modern_fixture exited $MODERN_STATUS, expected success exit 0" >&2
                exit 1
        fi
        if ! cmp -s "$MODERN_OUTPUT" "$ROOT/tests/fixtures/fixture.sh"; then
                echo "FAIL: modern fixture $modern_fixture output differs from tests/fixtures/fixture.sh" >&2
                exit 1
        fi
done

# Flag matrix fixtures: -U, -e (expiry 31/12/2099) and
# custom -i/-x/-l recover fixture.sh byte-for-byte.
for matrix_fixture in untraceable-4.0.3-pie.sh.x expiry-4.0.3-pie.sh.x \
        custom-exec-4.0.3-pie.sh.x; do
        named_case "matrix fixture $matrix_fixture recovered byte-for-byte"
        MATRIX_OUTPUT="$TEST_TMP/$matrix_fixture.out.sh"
        "$SCRIPT" "$ROOT/tests/fixtures/$matrix_fixture" \
                --outputfile "$MATRIX_OUTPUT" \
                >"$TEST_TMP/$matrix_fixture.out" 2>&1
        MATRIX_STATUS=$?
        if [ "$MATRIX_STATUS" -ne 0 ]; then
                cat "$TEST_TMP/$matrix_fixture.out" >&2
                echo "FAIL: matrix fixture $matrix_fixture exited $MATRIX_STATUS, expected success exit 0" >&2
                exit 1
        fi
        if ! cmp -s "$MATRIX_OUTPUT" "$ROOT/tests/fixtures/fixture.sh"; then
                echo "FAIL: matrix fixture $matrix_fixture output differs from tests/fixtures/fixture.sh" >&2
                exit 1
        fi
done

# Hardening fixtures: shc -H decrypts msg1..opts through
# arc4 (12 call sites with the mask prelude), text through
# arc4_hardrun, and tst2/chk2 are dead after exit(0); extraction
# requires that full generator signature and verifies the second
# integrity pair against the unaccounted data[] gaps. Both -H
# fixtures recover fixture-sh.sh byte-for-byte.
for hardening_fixture in hardening-4.0.3-pie.sh.x \
        untraceable-hardening-4.0.3-pie.sh.x; do
        named_case "hardening fixture $hardening_fixture recovered byte-for-byte"
        HARDENING_OUTPUT="$TEST_TMP/$hardening_fixture.out.sh"
        "$SCRIPT" "$ROOT/tests/fixtures/$hardening_fixture" \
                --outputfile "$HARDENING_OUTPUT" \
                >"$TEST_TMP/$hardening_fixture.out" 2>&1
        HARDENING_STATUS=$?
        if [ "$HARDENING_STATUS" -ne 0 ]; then
                cat "$TEST_TMP/$hardening_fixture.out" >&2
                echo "FAIL: hardening fixture $hardening_fixture exited $HARDENING_STATUS, expected success exit 0" >&2
                exit 1
        fi
        if ! cmp -s "$HARDENING_OUTPUT" "$ROOT/tests/fixtures/fixture-sh.sh"; then
                echo "FAIL: hardening fixture $hardening_fixture output differs from tests/fixtures/fixture-sh.sh" >&2
                exit 1
        fi
done

# A wrong hypothesis under -H must still fail the second integrity
# check by name, with no output: flipping the encrypted rlax byte
# (offset 0x6103 in this committed fixture, .data file offset equals
# its address) turns the redistributable flag off, so the engine
# rekeys with file invariants and text/tst2 decrypt wrong.
named_case "hardening wrong rlax hypothesis refused by second integrity"
TAMPERED_HARDENING="$TEST_TMP/tampered-hardening.sh.x"
cp -- "$ROOT/tests/fixtures/hardening-4.0.3-pie.sh.x" "$TAMPERED_HARDENING" || exit 1
RLAX_BYTE=$(od -An -tu1 -j 24835 -N 1 -- "$TAMPERED_HARDENING" | tr -d ' ')
printf "\\$(printf '%03o' $((RLAX_BYTE ^ 1)))" | dd of="$TAMPERED_HARDENING" bs=1 seek=24835 conv=notrunc 2>/dev/null || exit 1
TAMPERED_OUTPUT="$TEST_TMP/tampered-hardening.out.sh"
"$SCRIPT" "$TAMPERED_HARDENING" --outputfile "$TAMPERED_OUTPUT" \
        >"$TEST_TMP/tampered-hardening.out" 2>&1
TAMPERED_STATUS=$?
if [ "$TAMPERED_STATUS" -ne 1 ]; then
        cat "$TEST_TMP/tampered-hardening.out" >&2
        echo "FAIL: tampered hardening fixture exited $TAMPERED_STATUS, expected named failure exit 1" >&2
        exit 1
fi
if ! grep -Fq 'Decrypted source integrity check failed' \
        "$TEST_TMP/tampered-hardening.out"; then
        cat "$TEST_TMP/tampered-hardening.out" >&2
        echo "FAIL: tampered hardening fixture lacked the second integrity diagnostic" >&2
        exit 1
fi
if grep -Fq 'Decryption failed while writing output' \
        "$TEST_TMP/tampered-hardening.out"; then
        cat "$TEST_TMP/tampered-hardening.out" >&2
        echo "FAIL: integrity failure also named writing as a cause" >&2
        exit 1
fi
if [ -e "$TAMPERED_OUTPUT" ]; then
        echo "FAIL: tampered hardening fixture produced an output file" >&2
        exit 1
fi

# Item 1 under -H: the ambiguous-address guard names the real limit
# for the hardening layout (11), not the classic 14.
named_case "hardening ambiguous addresses name the 11-candidate limit"
HARDENING_DUMP="$TEST_TMP/hardening.dump.txt"
HARDENING_STRINGS="$TEST_TMP/hardening.strings.txt"
objdump -d -- "$ROOT/tests/fixtures/hardening-4.0.3-pie.sh.x" > "$HARDENING_DUMP" || exit 1
objdump -s -- "$ROOT/tests/fixtures/hardening-4.0.3-pie.sh.x" > "$HARDENING_STRINGS" || exit 1
sed -E '/call +2767/i\  000000: mov edi,0xdead00' "$HARDENING_DUMP" \
        > "$TEST_TMP/hardening-ambiguous.dump.txt" || exit 1
HARDENING_AMBIGUOUS_OUTPUT="$TEST_TMP/hardening-ambiguous.out.sh"
"$SCRIPT" "$ROOT/tests/fixtures/hardening-4.0.3-pie.sh.x" \
        --dumpfile "$TEST_TMP/hardening-ambiguous.dump.txt" \
        --stringfile "$HARDENING_STRINGS" \
        --outputfile "$HARDENING_AMBIGUOUS_OUTPUT" \
        >"$TEST_TMP/hardening-ambiguous.out" 2>&1
HARDENING_AMBIGUOUS_STATUS=$?
if [ "$HARDENING_AMBIGUOUS_STATUS" -ne 1 ] ||
        ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 11 candidates.' \
                "$TEST_TMP/hardening-ambiguous.out" ||
        [ -e "$HARDENING_AMBIGUOUS_OUTPUT" ]; then
        cat "$TEST_TMP/hardening-ambiguous.out" >&2
        echo "FAIL: hardening ambiguity did not name the 11-candidate limit" >&2
        exit 1
fi

# Clang and -Os fixtures: clang materializes each data[]
# field as lea base plus an immediate add on the same register, and
# gcc -Os keeps the mask and field addresses in registers across
# call sites. Both recover fixture.sh byte-for-byte -- clang through
# the lea+add pairing, -Os through register tracking that accepts
# only a complete set (stack mask first, 14 static fields, static
# password) with the double integrity check as the gate.
for codegen_fixture in clang-4.0.3-pie.sh.x opt-os-4.0.3-pie.sh.x; do
        named_case "codegen fixture $codegen_fixture recovered byte-for-byte"
        CODEGEN_OUTPUT="$TEST_TMP/$codegen_fixture.out.sh"
        "$SCRIPT" "$ROOT/tests/fixtures/$codegen_fixture" \
                --outputfile "$CODEGEN_OUTPUT" \
                >"$TEST_TMP/$codegen_fixture.out" 2>&1
        CODEGEN_STATUS=$?
        if [ "$CODEGEN_STATUS" -ne 0 ]; then
                cat "$TEST_TMP/$codegen_fixture.out" >&2
                echo "FAIL: codegen fixture $codegen_fixture exited $CODEGEN_STATUS, expected success exit 0" >&2
                exit 1
        fi
        if ! cmp -s "$CODEGEN_OUTPUT" "$ROOT/tests/fixtures/fixture.sh"; then
                echo "FAIL: codegen fixture $codegen_fixture output differs from tests/fixtures/fixture.sh" >&2
                exit 1
        fi
done

# Matrix limits, locked as named failures with no output file: -O2
# inlines arc4 into xsh() leaving no call sites (investigation proved no
# complete, stable inlined field set to extract from, so the refusal
# names the likely cause), and a foreign-format (shellc) binary is
# never a wrong extraction.
while IFS='|' read -r matrix_fixture matrix_diag; do
        named_case "matrix fixture $matrix_fixture refused by name"
        MATRIX_OUTPUT="$TEST_TMP/$matrix_fixture.out.sh"
        "$SCRIPT" "$ROOT/tests/fixtures/$matrix_fixture" \
                --outputfile "$MATRIX_OUTPUT" \
                >"$TEST_TMP/$matrix_fixture.out" 2>&1
        MATRIX_STATUS=$?
        if [ "$MATRIX_STATUS" -ne 1 ]; then
                cat "$TEST_TMP/$matrix_fixture.out" >&2
                echo "FAIL: matrix fixture $matrix_fixture exited $MATRIX_STATUS, expected named failure exit 1" >&2
                exit 1
        fi
        if ! grep -Fq "$matrix_diag" "$TEST_TMP/$matrix_fixture.out"; then
                cat "$TEST_TMP/$matrix_fixture.out" >&2
                echo "FAIL: matrix fixture $matrix_fixture lacked the named diagnostic" >&2
                exit 1
        fi
        if [ -e "$MATRIX_OUTPUT" ]; then
                echo "FAIL: matrix fixture $matrix_fixture produced an output file" >&2
                exit 1
        fi
done <<'MATRIX_LIMITS'
opt-o2-4.0.3-pie.sh.x|an optimized build may have inlined arc4
negative-shellc.sh.x|not a supported shc binary
MATRIX_LIMITS

# Item 5: with a generated dump, the no-candidate diagnostic names
# the user input it came from, never the removed temporary path.
if ! grep -Fq "object dump: [$ROOT/tests/fixtures/opt-o2-4.0.3-pie.sh.x]" \
        "$TEST_TMP/opt-o2-4.0.3-pie.sh.x.out" ||
        grep -Fq 'objdump.txt' "$TEST_TMP/opt-o2-4.0.3-pie.sh.x.out" ||
        grep -Fq 'strings.txt' "$TEST_TMP/opt-o2-4.0.3-pie.sh.x.out"; then
        cat "$TEST_TMP/opt-o2-4.0.3-pie.sh.x.out" >&2
        echo "FAIL: generated-dump diagnostic named a temporary path" >&2
        exit 1
fi

# A 15th arc4 call without the mask signature as the FIRST call is
# ambiguous: it must fail by name, never guess which call to drop.
named_case "15 arc4 calls without mask signature refused by name"
FORGED_MASK_DUMP="$TEST_TMP/forged-mask.dump.txt"
cp -- "$USER_DUMP" "$FORGED_MASK_DUMP" || exit 1
printf '  401000:\te8 00 00 00 00       \tcall   400f9b\n' >> "$FORGED_MASK_DUMP"
FORGED_MASK_OUTPUT="$TEST_TMP/forged-mask.out.sh"
"$SCRIPT" "$FIXTURE_COPY" --dumpfile "$FORGED_MASK_DUMP" \
        --stringfile "$USER_STRINGS" \
        --outputfile "$FORGED_MASK_OUTPUT" \
        >"$TEST_TMP/forged-mask.out" 2>&1
FORGED_MASK_STATUS=$?
if [ "$FORGED_MASK_STATUS" -ne 1 ]; then
        cat "$TEST_TMP/forged-mask.out" >&2
        echo "FAIL: forged 15-call dump exited $FORGED_MASK_STATUS, expected named failure exit 1" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 call count 15 without the shc >= 3.9.8 mask signature' \
        "$TEST_TMP/forged-mask.out"; then
        cat "$TEST_TMP/forged-mask.out" >&2
        echo "FAIL: forged 15-call dump lacked the named diagnostic" >&2
        exit 1
fi
if [ -e "$FORGED_MASK_OUTPUT" ]; then
        echo "FAIL: forged 15-call dump produced an output file" >&2
        exit 1
fi

# A bare 12-call count without the shc -H hardening signature
# (mask first call, arc4_hardrun(text) then exit(0), chkenv key
# prelude) is ambiguous: it must fail by name, never guess.
named_case "12 arc4 calls without hardening signature refused by name"
FORGED_HARDENING_DUMP="$TEST_TMP/forged-hardening.dump.txt"
awk 'BEGIN { for (i = 0; i < 12; i++) printf "  401000:\te8 00 00 00 00       \tcall   400f9b\n" }' \
        > "$FORGED_HARDENING_DUMP" || exit 1
FORGED_HARDENING_OUTPUT="$TEST_TMP/forged-hardening.out.sh"
"$SCRIPT" "$FIXTURE_COPY" --dumpfile "$FORGED_HARDENING_DUMP" \
        --stringfile "$USER_STRINGS" \
        --outputfile "$FORGED_HARDENING_OUTPUT" \
        >"$TEST_TMP/forged-hardening.out" 2>&1
FORGED_HARDENING_STATUS=$?
if [ "$FORGED_HARDENING_STATUS" -ne 1 ]; then
        cat "$TEST_TMP/forged-hardening.out" >&2
        echo "FAIL: forged 12-call dump exited $FORGED_HARDENING_STATUS, expected named failure exit 1" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 call count 12 without the shc -H hardening signature' \
        "$TEST_TMP/forged-hardening.out"; then
        cat "$TEST_TMP/forged-hardening.out" >&2
        echo "FAIL: forged 12-call dump lacked the named diagnostic" >&2
        exit 1
fi
if [ -e "$FORGED_HARDENING_OUTPUT" ]; then
        echo "FAIL: forged 12-call dump produced an output file" >&2
        exit 1
fi

# The suite reports its size and duration instead of a bare PASS.
SMOKE_ASSERTIONS=$(grep -c 'echo "FAIL'':' "$0")
echo "PASS: CLI smoke tests ($SMOKE_ASSERTIONS FAIL assertion sites, $NAMED_CASES named cases, $((SECONDS - SMOKE_START))s)"
