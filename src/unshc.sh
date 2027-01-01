#!/bin/bash
# UnSHc -- static recovery of SHc-encrypted scripts (*.sh.x), Linux x86-64.
# Bash + GNU userland (objdump, gcc, coreutils); not POSIX sh.
# License: GPL-3.0. Original idea by Luiz Otavio Duarte (LOD);
# developed by Yann CAM; modernized by Marcelo.
# Documentation: README.md and docs/ (architecture, compatibility,
# development). The environment must not choose the tools this script
# runs: PATH is fixed and the locale pinned for deterministic ranges.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
# Compatibility modes must not change text-utility behaviour.
unset GETOPT_COMPATIBLE POSIXLY_CORRECT
# Loader/compiler injection variables must not reach child processes.
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_PROFILE LD_BIND_NOW \
        LD_BIND_NOT LD_DYNAMIC_WEAK LD_ORIGIN_PATH LD_POINTER_GUARD \
        LD_SHOW_AUXV LD_USE_LOAD_BIAS LD_WARN LD_ASSUME_KERNEL
unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH CPATH \
        LIBRARY_PATH COMPILER_PATH GCC_EXEC_PREFIX GCC_COMPARE_DEBUG \
        GCC_COMPARE_DEBUG_SECOND DEPENDENCIES_OUTPUT SUNPRO_DEPENDENCIES
unset IFS CDPATH ENV BASH_ENV GLOBIGNORE
# Exported functions can shadow builtins; drop the ones relied on.
# What ran before line 1 (BASH_ENV) still requires `env -i` by the caller.
unset -f echo printf cd pwd command trap umask local return shift exit \
        test true false 2>/dev/null || :

VERSION="1.0.0"

# Named resource limits for untrusted input: exceeding one is a named
# error, never silent truncation or unbounded work.
MAX_INPUT_BYTES=67108864        # 64 MiB input binary
MAX_DUMP_BYTES=268435456        # 256 MiB per objdump dump (supplied or generated)
MAX_ARC4_CANDIDATES=128         # arc4() call-address candidates tried
MAX_TEXT_BYTES=16777216         # 16 MiB per extracted ARC4 argument (text included)
PROCESS_TIMEOUT_SECONDS=60      # per external process (objdump, gcc, generated)
MAX_ADDRESS_HEX_DIGITS=16       # 64-bit addresses, same bound as the user offset

# External commands are resolved once and invoked through variables.
OBJDUMP=$(command -v objdump 2>/dev/null)
GREP=$(command -v grep 2>/dev/null)
CUT=$(command -v cut 2>/dev/null)
RM=$(command -v rm 2>/dev/null)
UNIQ=$(command -v uniq 2>/dev/null)
SORT=$(command -v sort 2>/dev/null)
GCC=$(command -v gcc 2>/dev/null)
WC=$(command -v wc 2>/dev/null)
AWK=$(command -v awk 2>/dev/null)
SED=$(command -v sed 2>/dev/null)
TR=$(command -v tr 2>/dev/null)
HEAD=$(command -v head 2>/dev/null)
TAIL=$(command -v tail 2>/dev/null)
TIMEOUT=$(command -v timeout 2>/dev/null)
STAT=$(command -v stat 2>/dev/null)
MKTEMP=$(command -v mktemp 2>/dev/null)
CHMOD=$(command -v chmod 2>/dev/null)
MV=$(command -v mv 2>/dev/null)
MKDIR=$(command -v mkdir 2>/dev/null)
CAT=$(command -v cat 2>/dev/null)

# Every variable is initialized: an exported value must not change behaviour.
BINARY=""
SNAPSHOT_BINARY=""
DUMPFILE_SOURCE=""
STRINGFILE_SOURCE=""
WORKDIR=""
TEMP_OUTPUT=""
TEMP_WORKDIR=""
TMPBINARY=""
DUMPFILE=""
STRINGFILE=""
CALLFILE=""
CALLADDRFILE=""
CALLSIZEFILE=""
CALLADDR=""
CALLADDRS=""
CALL_COUNTS=""
CALL_COUNTS_READY=0
CALL_PATTERN=""
ARC4_CALL_COUNT=0
ARC4_MASK=0
ARC4_HARDENING=0
ARC4_VAR_COUNT=14
ARC4_TRACKED=0
TRACKED_KEY_ADDR=""
TRACKED_KEY_SIZE=""
HARDENING_TEXT_ADDR=""
HARDENING_TEXT_SIZE=""
HARDENING_DATA_ADDR=""
HARDENING_DATA_SIZE=""
GAPFILE=""
CTX_ADDR=""
CTX_SIZE=""
CALL_LINE=""
CONTEXT_START=0
OUTPUTFILE=""
OUTPUT_DIR=""
CLI_ACTION=""
OPERANDS=()
SEEN_ARC4=0
SEEN_DUMPFILE=0
SEEN_STRINGFILE=0
SEEN_OUTPUTFILE=0
SHORT_CLUSTER=""
SHORT_OPTION=""
SHORT_REST=""
bootstrap_command=""
TAILNUMBER=0
TAILMAX=0
FOUND_ARC4=0
GCC_STATUS=0
DECRYPT_STATUS=0
EXTRACT_STATUS=0
i=0
j=0
x=0
c=0
KEY=""
KEY_ADDR=""
KEY_SIZE=""
KEY_SIZE_VALUE=0
NLINES=0
LASTBYTE=0
STRING=""
FINALSTRING=""
NBYTES=""
NBYTES_VALUE=0
LISTOFADDR=()
LISTOFSIZE=()
VAR_MSG1="" VAR_MSG1_Z=""
VAR_DATE="" VAR_DATE_Z=""
VAR_SHLL="" VAR_SHLL_Z=""
VAR_INLO="" VAR_INLO_Z=""
VAR_XECC="" VAR_XECC_Z=""
VAR_LSTO="" VAR_LSTO_Z=""
VAR_TST1="" VAR_TST1_Z=""
VAR_CHK1="" VAR_CHK1_Z=""
VAR_MSG2="" VAR_MSG2_Z=""
VAR_RLAX="" VAR_RLAX_Z=""
VAR_OPTS="" VAR_OPTS_Z=""
VAR_TEXT="" VAR_TEXT_Z=""
VAR_TST2="" VAR_TST2_Z=""
VAR_CHK2="" VAR_CHK2_Z=""
VAR_PSWD=""
# Strip inherited export attributes so children do not inherit state.
export -n VERSION MAX_INPUT_BYTES MAX_DUMP_BYTES MAX_ARC4_CANDIDATES \
        MAX_TEXT_BYTES \
        PROCESS_TIMEOUT_SECONDS MAX_ADDRESS_HEX_DIGITS \
        OBJDUMP GREP CUT RM UNIQ SORT GCC WC AWK SED TR HEAD TAIL TIMEOUT \
        STAT MKTEMP CHMOD MV MKDIR CAT \
        BINARY SNAPSHOT_BINARY DUMPFILE_SOURCE STRINGFILE_SOURCE \
        WORKDIR TEMP_OUTPUT TEMP_WORKDIR TMPBINARY DUMPFILE \
        STRINGFILE CALLFILE CALLADDRFILE CALLSIZEFILE CALLADDR CALLADDRS CALL_COUNTS CALL_COUNTS_READY \
        CALL_PATTERN ARC4_CALL_COUNT ARC4_MASK ARC4_HARDENING ARC4_VAR_COUNT ARC4_TRACKED TRACKED_KEY_ADDR TRACKED_KEY_SIZE HARDENING_TEXT_ADDR HARDENING_TEXT_SIZE HARDENING_DATA_ADDR HARDENING_DATA_SIZE GAPFILE CTX_ADDR CTX_SIZE CALL_LINE CONTEXT_START OUTPUTFILE OUTPUT_DIR CLI_ACTION OPERANDS SEEN_ARC4 SEEN_DUMPFILE SEEN_STRINGFILE SEEN_OUTPUTFILE SHORT_CLUSTER SHORT_OPTION SHORT_REST bootstrap_command TAILNUMBER TAILMAX \
        FOUND_ARC4 GCC_STATUS DECRYPT_STATUS EXTRACT_STATUS i j x c KEY KEY_ADDR KEY_SIZE \
        KEY_SIZE_VALUE NLINES LASTBYTE STRING FINALSTRING NBYTES \
        NBYTES_VALUE LISTOFADDR LISTOFSIZE \
        VAR_MSG1 VAR_MSG1_Z VAR_DATE VAR_DATE_Z VAR_SHLL VAR_SHLL_Z \
        VAR_INLO VAR_INLO_Z VAR_XECC VAR_XECC_Z VAR_LSTO VAR_LSTO_Z \
        VAR_TST1 VAR_TST1_Z VAR_CHK1 VAR_CHK1_Z VAR_MSG2 VAR_MSG2_Z \
        VAR_RLAX VAR_RLAX_Z VAR_OPTS VAR_OPTS_Z VAR_TEXT VAR_TEXT_Z \
        VAR_TST2 VAR_TST2_Z VAR_CHK2 VAR_CHK2_Z VAR_PSWD 2>/dev/null || :

# Remove only what this execution created. A cleanup failure names the
# residue path and never masks the exit status.
function clean(){
        if [ -z "$RM" ]; then
                return 0
        fi
        if [ -n "$TEMP_OUTPUT" ] && [ -e "$TEMP_OUTPUT" ]; then
                if ! "$RM" -f -- "$TEMP_OUTPUT"; then
                        echo "[!] Warning, temporary output cleanup failed, residue left at: [$(display_value "$TEMP_OUTPUT")]" >&2
                fi
        fi
        if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
                if ! "$RM" -rf -- "$WORKDIR"; then
                        echo "[!] Warning, temporary directory cleanup failed, residue left at: [$(display_value "$WORKDIR")]" >&2
                fi
        fi
}
# Install cleanup before creating anything.
trap clean EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Escape control characters before echoing a user-supplied value, so a
# hostile filename cannot forge terminal output or log lines.
function display_value(){
        local value=$1 escaped="" char hex i
        for ((i = 0; i < ${#value}; i++)); do
                char=${value:i:1}
                if [[ "$char" == [[:cntrl:]] ]]; then
                        printf -v hex '\\x%02x' "'$char"
                        escaped+=$hex
                else
                        escaped+=$char
                fi
        done
        printf '%s' "$escaped"
}

# Index into the ordered arc4() argument list (14 classic, 12 under -H).
j=0

function usage(){
        printf '[*] Usage : %s [OPTIONS] <file.sh.x>\n' "$(display_value "$0")"
        printf "\t -h | --help                          : print this help message\n"
        printf "\t --version                            : print the version and exit\n"
        printf "\t -a OFFSET | --arc4 OFFSET            : specify the arc4() offset arbitrarily (without 0x prefix)\n"
        printf "\t -d DUMPFILE | --dumpfile DUMPFILE    : provide an object dump file (objdump -D script.sh.x > DUMPFILE)\n"
        printf "\t -s STRFILE | --stringfile STRFILE    : provide a string dump file (objdump -s script.sh.x > STRFILE)\n"
        printf "\t -o OUTFILE | --outputfile OUTFILE    : indicate the output file name\n\n"
        printf "[*] e.g : \n"
        printf '\t%s script.sh.x\n' "$(display_value "$0")"
        printf '\t%s script.sh.x -o script_decrypted.sh\n' "$(display_value "$0")"
        printf '\t%s script.sh.x -a 400f9b\n' "$(display_value "$0")"
        printf '\t%s script.sh.x -d /tmp/dumpfile -s /tmp/strfile\n' "$(display_value "$0")"
        printf '\t%s script.sh.x -a 400f9b -d /tmp/dumpfile -s /tmp/strfile -o script_decrypted.sh\n' "$(display_value "$0")"
        printf "[*] Options may follow the input file; long options accept --opt=value.\n"
        printf "[*] Long-option abbreviation is not supported; a repeated value option is an error.\n"
}

# Operational failures exit 1; usage errors exit 2, usage on stderr.
function exit_error(){
        exit 1
}

function exit_usage(){
        echo "[-] $1" >&2
        usage >&2
        exit 2
}

function banner(){
		echo
		echo "    •   • •   •  •••• •   •  •••  "
        echo "    •   • ••  • •     •   • •     "
        echo "    •   • • • •  •••  ••••• •     "
        echo "    •   • •  ••     • •   • •     "
        echo "     •••  •   • ••••  •   •  •••  "
        echo
        echo "UnSHc - SHc Script Decryptor"
        echo "Version: $VERSION"
        echo
        echo "Independent development project."
        echo "A static recovery tool for SHc-encrypted scripts."
		echo
        echo "https://github.com/marcelositr/UnSHc"
        echo "------------------------------"
        echo
}

# Check every external command before processing input.
function check_binaries() {
        local command_name
        for command_name in objdump grep cut rm uniq sort gcc wc awk sed tr head tail mktemp chmod mv timeout stat mkdir cat; do
                if ! command -v "$command_name" >/dev/null 2>&1; then
                        echo "[-] Error, required command not found: $command_name" >&2
                        exit_error
                fi
        done
}

# Reject an oversized file before processing; bound the size text first.
function check_file_size_limit() {
        local file_path=$1 limit_bytes=$2 limit_name=$3 file_size
        file_size=$("$STAT" -c %s -- "$file_path") || {
                echo "[-] Error, cannot determine size of $limit_name: [$(display_value "$file_path")]" >&2
                exit_error
        }
        if [[ ! "$file_size" =~ ^[0-9]+$ ]] || [ "${#file_size}" -gt 18 ]; then
                echo "[-] Error, size representation of $limit_name is too large: [$(display_value "$file_path")]" >&2
                exit_error
        fi
        if [ "$file_size" -gt "$limit_bytes" ]; then
                echo "[-] Error, $limit_name exceeds the ${limit_bytes}-byte limit: [$(display_value "$file_path")] ($file_size bytes)" >&2
                exit_error
        fi
}

# Every process that can hang on untrusted input runs under the named
# timeout; there is no silent fallback without GNU timeout.
function run_with_timeout() {
        "$TIMEOUT" -k 5s "${PROCESS_TIMEOUT_SECONDS}s" "$@"
}

# Pipeline stages are checked through PIPESTATUS: a killed stage is a
# named error with no output, never a partial scan treated as complete.
function check_scan_timeout() {
        local scan_name=$1 scan_source=$2 scan_status
        shift 2
        for scan_status in "$@"; do
                if [ "$scan_status" -eq 124 ]; then
                        echo "[-] Error, $scan_name timed out after ${PROCESS_TIMEOUT_SECONDS}s scanning: [$(display_value "$scan_source")]" >&2
                        exit_error
                fi
        done
}

# Encode hex as \xNN escapes in one awk pass. One gsub, not a printf
# per byte: Fedora gawk 5.4.1 is pathologically slow at millions of
# printf calls. Output format is unchanged, odd trailing nibble included.
function hex_to_escaped(){
        run_with_timeout "$AWK" '{
                if (length($0) % 2) {
                        tail = substr($0, length($0))
                        $0 = substr($0, 1, length($0) - 1)
                } else
                        tail = ""
                gsub(/../, "\\x&")
                printf "%s", $0
                if (tail != "")
                        printf "\\x%s", tail
        }'
}

# Snapshot untrusted input once and process only the snapshot, so
# replacing the original mid-run cannot desynchronize extraction. The
# copy is capped while produced; a size change is a named error.
function snapshot_file() {
        local source_path=$1 snapshot_path=$2 limit_bytes=$3 limit_name=$4
        local source_size snapshot_size copy_status
        check_file_size_limit "$source_path" "$limit_bytes" "$limit_name"
        source_size=$("$STAT" -c %s -- "$source_path") || {
                echo "[-] Error, cannot determine size of $limit_name: [$(display_value "$source_path")]" >&2
                exit_error
        }
        run_with_timeout "$HEAD" -c $((limit_bytes + 1)) -- "$source_path" > "$snapshot_path"
        copy_status=$?
        if [ "$copy_status" -eq 124 ]; then
                echo "[-] Error, timed out after ${PROCESS_TIMEOUT_SECONDS}s snapshotting $limit_name: [$(display_value "$source_path")]" >&2
                exit_error
        fi
        if [ "$copy_status" -ne 0 ]; then
                echo "[-] Error, cannot snapshot $limit_name: [$(display_value "$source_path")]" >&2
                exit_error
        fi
        check_file_size_limit "$snapshot_path" "$limit_bytes" "$limit_name snapshot"
        snapshot_size=$("$STAT" -c %s -- "$snapshot_path") || {
                echo "[-] Error, cannot determine size of $limit_name snapshot: [$(display_value "$source_path")]" >&2
                exit_error
        }
        if [ "$snapshot_size" -ne "$source_size" ]; then
                echo "[-] Error, $limit_name changed while being snapshotted: [$(display_value "$source_path")]" >&2
                exit_error
        fi
}

# Generated dumps are capped while produced, so a forged binary
# cannot fill the disk through objdump.
function generate_dump() {
        local dump_status
        if [ "$DUMPFILE" = "$WORKDIR/objdump.txt" ]; then
                run_with_timeout "$OBJDUMP" -D -- "$SNAPSHOT_BINARY" | "$HEAD" -c $((MAX_DUMP_BYTES + 1)) > "$DUMPFILE"
                dump_status=${PIPESTATUS[0]}
                if [ "$dump_status" -eq 124 ]; then
                        echo "[-] Error, objdump timed out after ${PROCESS_TIMEOUT_SECONDS}s generating the object dump" >&2
                        exit_error
                fi
                check_file_size_limit "$DUMPFILE" "$MAX_DUMP_BYTES" "generated object dump"
                if [ "$dump_status" -ne 0 ]; then
                        echo "[-] Error generating object dump" >&2
                        exit_error
                fi
        fi
        if [ "$STRINGFILE" = "$WORKDIR/strings.txt" ]; then
                run_with_timeout "$OBJDUMP" -s -- "$SNAPSHOT_BINARY" | "$HEAD" -c $((MAX_DUMP_BYTES + 1)) > "$STRINGFILE"
                dump_status=${PIPESTATUS[0]}
                if [ "$dump_status" -eq 124 ]; then
                        echo "[-] Error, objdump timed out after ${PROCESS_TIMEOUT_SECONDS}s generating the string dump" >&2
                        exit_error
                fi
                check_file_size_limit "$STRINGFILE" "$MAX_DUMP_BYTES" "generated string dump"
                if [ "$dump_status" -ne 0 ]; then
                        echo "[-] Error generating string dump" >&2
                        exit_error
                fi
        fi
}

# Print argument addresses from dump lines. Non-PIE loads an absolute
# immediate; PIE uses RIP-relative lea, whose target is recomputed
# (next instruction address + signed displacement), never trusted from
# the objdump comment. Too-wide values yield nothing and the caller
# fails by name. Clang loads a data[] field as lea base + adjacent
# add $imm on the same register; only that exact pairing is summed,
# and a context separator or call line breaks the pairing.
function extract_argument_addresses(){
        run_with_timeout "$AWK" '
        function hexval(s,   n, i, v) {
                n = 0
                for (i = 1; i <= length(s); i++) {
                        v = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1
                        if (v < 0) return -1
                        n = n * 16 + v
                }
                return n
        }
        function flush(   ) {
                if (pending) printf "0x%04x\n", pending_target
                pending = 0
        }
        {
                line = $0
                if (line == "--" || line ~ /(^|[[:space:]])call[q]?[[:space:]]/) {
                        flush()
                        next
                }
                if (pending && match(line, /add[[:space:]]+\$0[xX][0-9a-fA-F]+[[:space:]]*,[[:space:]]*%[a-z0-9]+/)) {
                        addstr = substr(line, RSTART, RLENGTH)
                        regstr = addstr
                        sub(/.*%/, "", regstr)
                        immstr = addstr
                        sub(/add[[:space:]]+\$0[xX]/, "", immstr)
                        sub(/[[:space:]]*,.*/, "", immstr)
                        if (regstr == pending_reg && length(immstr) <= 8) {
                                pending_target += hexval(immstr)
                                flush()
                                next
                        }
                }
                flush()
                if (match(line, /lea[[:space:]]+-?0[xX][0-9a-fA-F]+\(%rip\)[[:space:]]*,[[:space:]]*%[a-z0-9]+/)) {
                        addrstr = $1
                        sub(/:$/, "", addrstr)
                        bytes = 0
                        for (f = 2; f <= NF; f++) {
                                if ($f == "lea") break
                                if ($f ~ /^[0-9a-fA-F][0-9a-fA-F]$/) bytes++
                        }
                        leastr = substr(line, RSTART, RLENGTH)
                        regstr = leastr
                        sub(/.*%/, "", regstr)
                        dispstr = leastr
                        sub(/lea[[:space:]]+/, "", dispstr)
                        sub(/\(%rip\).*/, "", dispstr)
                        neg = (dispstr ~ /^-/)
                        sub(/^-?0[xX]/, "", dispstr)
                        if (length(addrstr) > 12 || length(dispstr) > 8 || bytes == 0) next
                        target = hexval(addrstr) + bytes + (neg ? -hexval(dispstr) : hexval(dispstr))
                        if (target > 0) {
                                pending = 1
                                pending_target = target
                                pending_reg = regstr
                        }
                        next
                }
                rest = line
                while (match(rest, /0[xX][0-9a-fA-F]{6,}/)) {
                        print tolower(substr(rest, RSTART, RLENGTH))
                        rest = substr(rest, RSTART + RLENGTH)
                }
        }
        END { flush() }'
}

# Print the direct call target on dump line $1, or nothing.
function dump_call_target(){
        "$SED" -n "${1}p" -- "$DUMPFILE" | "$GREP" -a -iEo "(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?[[:xdigit:]]{4,}" | "$GREP" -a -Eo "[[:xdigit:]]{4,}" | "$TR" "[:upper:]" "[:lower:]" | "$HEAD" -n 1
}

# Extract the (address, size) pair set up on dump lines $1..$2 into
# CTX_ADDR/CTX_SIZE; either may be empty when the shape is absent.
function context_addr_size(){
        local context
        context=$("$SED" -n "${1},${2}p" -- "$DUMPFILE")
        CTX_SIZE=$(printf '%s\n' "$context" | "$GREP" -a -iEo 'mov[[:space:]]+\$0[xX][[:xdigit:]]+[[:space:]]*,[[:space:]]*%esi([^[:alnum:]]|$)' | "$GREP" -a -Eio '0[xX][[:xdigit:]]+' | "$TR" "[:upper:]" "[:lower:]" | "$HEAD" -n 1)
        CTX_ADDR=$(printf '%s\n' "$context" | "$GREP" -a -ivE '\$0[xX][[:xdigit:]]+[[:space:]]*,[[:space:]]*%(e|r)?si([^[:alnum:]]|$)' | "$GREP" -a -iE 'lea|mov' | extract_argument_addresses | "$HEAD" -n 1)
}

# Verify the shc -H layout structurally. Under -H, arc4 has exactly
# 12 call sites (mask prelude + msg1..opts); text goes through
# arc4_hardrun and the later arc4(text/tst2/chk2) are dead code, and
# the 13-call target is the hardening allowlist strcmp. Required:
# mask signature first; arc4_hardrun(text, text_z) then exit(0) after
# the 12th call; chkenv key(&data) then key(&mask) before the first
# call. A bare 12-call count is never enough to guess.
function verify_hardening_signature(){
        local -a arc4_lines=() prior_calls=()
        local first_line last_line line hardrun_line hardrun_target
        local exit_line exit_target key_mask_line key_data_line
        local key_mask_target key_data_target
        run_with_timeout "$GREP" -a -inE "$CALL_PATTERN" -- "$DUMPFILE" | "$CUT" -d: -f1 > "$WORKDIR/arc4-lines.txt"
        check_scan_timeout "hardening signature scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
        mapfile -t arc4_lines < "$WORKDIR/arc4-lines.txt"
        if [ "${#arc4_lines[@]}" -ne 12 ]; then
                return 1
        fi
        first_line=${arc4_lines[0]}
        last_line=${arc4_lines[11]}
        # 1. Mask signature as first call, same check as the 15-call path.
        run_with_timeout "$GREP" -a -iB 6 -m 1 -E "$CALL_PATTERN" -- "$DUMPFILE" > "$WORKDIR/mask-context.txt"
        check_scan_timeout "mask signature scan" "$DUMPFILE_SOURCE" "$?"
        if ! "$GREP" -a -qiE 'lea[[:space:]]+-?0[xX][[:xdigit:]]+\(%(rbp|rsp)\)' "$WORKDIR/mask-context.txt" || ! "$GREP" -a -qiE 'mov[[:space:]]+\$0[xX]8[[:space:]]*,[[:space:]]*%esi([^[:alnum:]]|$)' "$WORKDIR/mask-context.txt"; then
                return 1
        fi
        # 2. arc4_hardrun(text, text_z); exit(0); right after opts.
        hardrun_line=""
        for ((line = last_line + 1; line <= last_line + 6; line++)); do
                if [ -n "$(dump_call_target "$line")" ]; then
                        hardrun_line=$line
                        break
                fi
        done
        if [ -z "$hardrun_line" ]; then
                return 1
        fi
        hardrun_target=$(dump_call_target "$hardrun_line")
        if [ -z "$hardrun_target" ] || [ "$hardrun_target" = "$CALLADDR" ]; then
                return 1
        fi
        context_addr_size $((last_line + 1)) $((hardrun_line - 1))
        HARDENING_TEXT_ADDR=$CTX_ADDR
        HARDENING_TEXT_SIZE=$CTX_SIZE
        if [[ ! "$HARDENING_TEXT_ADDR" =~ ^0x[[:xdigit:]]{4,16}$ || ! "$HARDENING_TEXT_SIZE" =~ ^0x[[:xdigit:]]+$ ]]; then
                return 1
        fi
        exit_line=""
        for ((line = hardrun_line + 1; line <= hardrun_line + 4; line++)); do
                if [ -n "$(dump_call_target "$line")" ]; then
                        exit_line=$line
                        break
                fi
        done
        if [ -z "$exit_line" ]; then
                return 1
        fi
        exit_target=$(dump_call_target "$exit_line")
        if [ -z "$exit_target" ] || [ "$exit_target" = "$CALLADDR" ] || [ "$exit_target" = "$hardrun_target" ]; then
                return 1
        fi
        if ! "$SED" -n "$((hardrun_line + 1)),$((exit_line - 1))p" -- "$DUMPFILE" | "$GREP" -a -qiE 'mov[[:space:]]+\$0[xX]0+[[:space:]]*,[[:space:]]*%edi([^[:alnum:]]|$)|xor[[:space:]]+%edi[[:space:]]*,[[:space:]]*%edi'; then
                return 1
        fi
        # 3. chkenv key(&data, sizeof(data)); key(&mask, 8); arc4(&mask, 8).
        "$HEAD" -n $((first_line - 1)) -- "$DUMPFILE" | run_with_timeout "$GREP" -a -inE '(^|[[:space:]])call[q]?[[:space:]]' | "$CUT" -d: -f1 | "$TAIL" -n 3 > "$WORKDIR/prior-calls.txt"
        check_scan_timeout "hardening signature scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
        mapfile -t prior_calls < "$WORKDIR/prior-calls.txt"
        if [ "${#prior_calls[@]}" -ne 3 ]; then
                return 1
        fi
        key_data_line=${prior_calls[1]}
        key_mask_line=${prior_calls[2]}
        key_data_target=$(dump_call_target "$key_data_line")
        key_mask_target=$(dump_call_target "$key_mask_line")
        if [ -z "$key_data_target" ] || [ "$key_data_target" != "$key_mask_target" ] || [ "$key_data_target" = "$CALLADDR" ] || [ "$(dump_call_target "${prior_calls[0]}")" != "$key_data_target" ]; then
                return 1
        fi
        # The key(&mask) setup is the stack lea with $0x8 in %esi.
        if ! "$SED" -n "$((key_data_line + 1)),$((key_mask_line - 1))p" -- "$DUMPFILE" | "$GREP" -a -qiE 'lea[[:space:]]+-?0[xX][[:xdigit:]]+\(%(rbp|rsp)\)'; then
                return 1
        fi
        context_addr_size $((${prior_calls[0]} + 1)) $((key_data_line - 1))
        HARDENING_DATA_ADDR=$CTX_ADDR
        HARDENING_DATA_SIZE=$CTX_SIZE
        if [[ ! "$HARDENING_DATA_ADDR" =~ ^0x[[:xdigit:]]{4,16}$ || ! "$HARDENING_DATA_SIZE" =~ ^0x[[:xdigit:]]+$ ]]; then
                return 1
        fi
        return 0
}

# arc4() is the most called function: 14 classic call sites, 15 with
# the shc >= 3.9.8 mask prelude, 12 under -H (tried only when no
# 14/15 candidate exists, full signature still required).
function extract_arc4_call_addr(){
	TAILNUMBER=$1
	# The call-count scan is computed once and cached: recomputing per
	# candidate amplified a forged dump up to MAX_ARC4_CANDIDATES.
	if [ "$CALL_COUNTS_READY" -eq 0 ]; then
		# grep -a: binary bytes in a dump must not hide matches.
		# shellcheck disable=SC2016
		run_with_timeout "$GREP" -a -iEo "(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?[[:xdigit:]]{4,}" -- "$DUMPFILE" | "$GREP" -a -Eo "[[:xdigit:]]{4,}" | "$TR" "[:upper:]" "[:lower:]" | run_with_timeout "$SORT" | "$UNIQ" -c > "$WORKDIR/call-counts.txt"
		check_scan_timeout "arc4 call-count scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
		CALL_COUNTS=$(<"$WORKDIR/call-counts.txt")
		CALLADDRS=$(printf '%s\n' "$CALL_COUNTS" | "$AWK" '$1 == 14 || $1 == 15 { print $2 }' | LC_ALL=C "$SORT")
		if [ -z "$CALLADDRS" ]; then
			# A 12-call target may be -H; signature still required.
			CALLADDRS=$(printf '%s\n' "$CALL_COUNTS" | "$AWK" '$1 == 12 { print $2 }' | LC_ALL=C "$SORT")
		fi
		# Bound extracted addresses like the user offset.
		if printf '%s\n' "$CALLADDRS" | "$AWK" -v max="$MAX_ADDRESS_HEX_DIGITS" 'length($0) > max { found = 1 } END { exit !found }'; then
			echo "[-] ARC4 address candidate exceeds $MAX_ADDRESS_HEX_DIGITS hexadecimal digits." >&2
			exit_error
		fi
		if [ -z "$CALLADDRS" ]; then
			# No candidate: an optimized build inlined arc4, or the
			# input is not shc output. Named refusal, never a guess.
			echo "[-] Error, no arc4() call candidates extracted from object dump: [$(display_value "$DUMPFILE_SOURCE")]; an optimized build may have inlined arc4 (for example CFLAGS=-O2), or the input is not a supported shc binary" >&2
			exit_error
		fi
		TAILMAX=$("$WC" -l <<< "$CALLADDRS")
		if [ "$TAILMAX" -gt "$MAX_ARC4_CANDIDATES" ]; then
			echo "[-] Too many ARC4 address candidates: $TAILMAX (limit $MAX_ARC4_CANDIDATES)." >&2
			exit_error
		fi
		CALL_COUNTS_READY=1
	fi
	CALLADDR=$(printf '%s\n' "$CALLADDRS" | "$TAIL" -n "$TAILNUMBER" | "$HEAD" -n 1)
	if [[ -z "$CALLADDR" || $TAILNUMBER -gt $TAILMAX ]]; then
		echo "[-] Unable to define arc4() call address from object dump: [$(display_value "$DUMPFILE_SOURCE")]" >&2
		exit_error
	fi
	echo "[+] ARC4 address call candidate : [0x$CALLADDR]"
}

# Register-tracking fallback, only when the grep-context mask
# signature fails on a 15-call candidate: gcc -Os keeps mask and
# field addresses in registers across call sites. Tracks per register
# a static address/immediate, a stack address, or unknown; accepted
# only as a complete set (stack mask size 8 first, 14 distinct static
# fields with sizes, static password pair), integrity check as gate.
# Caller-saved registers are not clobbered at calls: -Os relies on
# %rdi surviving an intervening call. Incomplete returns 1.
# Anything incomplete returns 1 and the caller fails by name.
function extract_tracked_arguments(){
        local tracked tracked_status line addr size
        local -a tracked_addr=() tracked_size=()
        TRACKED_KEY_ADDR=""
        TRACKED_KEY_SIZE=""
        run_with_timeout "$AWK" -v arc4="$CALLADDR" '
        function hexval(s,   n, i, v) {
                n = 0
                for (i = 1; i <= length(s); i++) {
                        v = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1
                        if (v < 0) return -1
                        n = n * 16 + v
                }
                return n
        }
        function parse_imm(s,   neg) {
                neg = (s ~ /^-/)
                sub(/^-?0[xX]/, "", s)
                if (length(s) > 8 || s !~ /^[0-9a-fA-F]+$/) return ""
                return neg ? -hexval(s) : hexval(s)
        }
        function norm(r) {
                sub(/^%/, "", r)
                if (r ~ /^(eax|ax|al|ah)$/) return "rax"
                if (r ~ /^(ebx|bx|bl|bh)$/) return "rbx"
                if (r ~ /^(ecx|cx|cl|ch)$/) return "rcx"
                if (r ~ /^(edx|dx|dl|dh)$/) return "rdx"
                if (r ~ /^(esi|si|sil)$/) return "rsi"
                if (r ~ /^(edi|di|dil)$/) return "rdi"
                if (r ~ /^(ebp|bp|bpl)$/) return "rbp"
                if (r ~ /^(esp|sp|spl)$/) return "rsp"
                if (r ~ /^r[0-9]+[dwb]$/) sub(/[dwb]$/, "", r)
                return r
        }
        function setreg(r, k, v) { kind[r] = k; val[r] = v }
        function fmt(r) {
                if (kind[r] == "static") return sprintf("0x%04x", val[r])
                if (kind[r] == "stack") return "STACK"
                return "UNKNOWN"
        }
        {
                addrstr = $1
                if (addrstr !~ /^[0-9a-fA-F]+:$/) next
                sub(/:$/, "", addrstr)
                mi = 0
                for (f = 2; f <= NF; f++) {
                        if ($f ~ /^[0-9a-fA-F][0-9a-fA-F]$/) continue
                        mi = f
                        break
                }
                if (mi == 0) next
                mnem = $mi
                ops = ""
                for (f = mi + 1; f <= NF; f++) ops = ops (ops == "" ? "" : " ") $f
                sub(/[[:space:]]*#.*/, "", ops)
                gsub(/[[:space:]]/, "", ops)
                # Manual split: reused split() array crashes gawk here.
                nops = 1; part1 = ops; part2 = ""; part3 = ""
                ci = index(ops, ",")
                if (ci > 0) {
                        part1 = substr(ops, 1, ci - 1)
                        rest = substr(ops, ci + 1)
                        nops = 2
                        ci = index(rest, ",")
                        if (ci > 0) { part2 = substr(rest, 1, ci - 1); part3 = substr(rest, ci + 1); nops = 3 }
                        else part2 = rest
                }
                if (mnem ~ /^call/) {
                        target = part1
                        sub(/^\*/, "", target)
                        sub(/<.*/, "", target)
                        if (tolower(target) == arc4) {
                                calls++
                                if (calls == 2) printf "P %s %s\n", last_addr, last_size
                                printf "A %s %s\n", fmt("rdi"), (kind["rsi"] == "static" ? sprintf("0x%x", val["rsi"]) : "UNKNOWN")
                        } else {
                                last_addr = fmt("rdi")
                                last_size = (kind["rsi"] == "static" ? sprintf("0x%x", val["rsi"]) : "UNKNOWN")
                        }
                        next
                }
                if (mnem == "lea" && nops == 2) {
                        dst = norm(part2)
                        src = part1
                        if (src ~ /^-?0[xX][0-9a-fA-F]+\(%rip\)$/) {
                                disp = src
                                sub(/\(%rip\)$/, "", disp)
                                d = parse_imm(disp)
                                if (d == "" || length(addrstr) > 12) { setreg(dst, "unknown", 0); next }
                                setreg(dst, "static", hexval(addrstr) + (mi - 2) + d)
                                next
                        }
                        if (match(src, /^-?0[xX][0-9a-fA-F]+\(%[a-z0-9]+\)$/)) {
                                disp = src
                                sub(/\(.*/, "", disp)
                                base = src
                                sub(/.*\(%/, "", base)
                                sub(/\)$/, "", base)
                                base = norm(base)
                                d = parse_imm(disp)
                                if (d == "") { setreg(dst, "unknown", 0); next }
                                if (kind[base] == "static") setreg(dst, "static", val[base] + d)
                                else if (base == "rsp" || base == "rbp" || kind[base] == "stack") setreg(dst, "stack", 0)
                                else setreg(dst, "unknown", 0)
                                next
                        }
                        if (src ~ /^\(%[a-z0-9]+\)$/) {
                                base = src
                                sub(/^\(%/, "", base)
                                sub(/\)$/, "", base)
                                base = norm(base)
                                setreg(dst, kind[base], val[base])
                                next
                        }
                        setreg(dst, "unknown", 0)
                        next
                }
                if (mnem ~ /^mov/ && nops == 2 && part2 ~ /^%/) {
                        dst = norm(part2)
                        if (part1 ~ /^\$-?0[xX][0-9a-fA-F]+$/) {
                                imm = part1
                                sub(/^\$/, "", imm)
                                d = parse_imm(imm)
                                if (d == "") setreg(dst, "unknown", 0)
                                else setreg(dst, "static", d)
                        } else if (part1 ~ /^%[a-z0-9]+$/) {
                                src = norm(part1)
                                setreg(dst, kind[src], val[src])
                        } else {
                                setreg(dst, "unknown", 0)
                        }
                        next
                }
                if (mnem == "add" && nops == 2 && part2 ~ /^%/) {
                        dst = norm(part2)
                        if (part1 ~ /^\$-?0[xX][0-9a-fA-F]+$/ && kind[dst] == "static") {
                                imm = part1
                                sub(/^\$/, "", imm)
                                d = parse_imm(imm)
                                if (d == "") setreg(dst, "unknown", 0)
                                else val[dst] += d
                        } else {
                                setreg(dst, "unknown", 0)
                        }
                        next
                }
                if (mnem == "xor" && nops == 2 && part1 == part2 && part2 ~ /^%/) {
                        setreg(norm(part2), "static", 0)
                        next
                }
                if (mnem !~ /^(cmp|test|push|jmp|je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|ret|nop|endbr64)/ && nops >= 2 && (nops == 3 ? part3 : part2) ~ /^%[a-z0-9]+$/) {
                        setreg(norm((nops == 3 ? part3 : part2)), "unknown", 0)
                }
        }' "$DUMPFILE" > "$WORKDIR/tracked-arguments.txt"
        tracked_status=$?
        check_scan_timeout "register-tracking scan" "$DUMPFILE_SOURCE" "$tracked_status"
        if [ "$tracked_status" -ne 0 ]; then
                return 1
        fi
        tracked=$(<"$WORKDIR/tracked-arguments.txt")
        while read -r line addr size; do
                case "$line" in
                A) tracked_addr+=("$addr"); tracked_size+=("$size") ;;
                P) TRACKED_KEY_ADDR=$addr; TRACKED_KEY_SIZE=$size ;;
                esac
        done <<< "$tracked"
        if [ "${#tracked_addr[@]}" -ne 15 ] || [ "${tracked_addr[0]}" != "STACK" ] || [ "${tracked_size[0]}" != "0x8" ]; then
                return 1
        fi
        LISTOFADDR=("${tracked_addr[@]:1}")
        LISTOFSIZE=("${tracked_size[@]:1}")
        if [[ ! "$TRACKED_KEY_ADDR" =~ ^0x[[:xdigit:]]{4,16}$ || ! "$TRACKED_KEY_SIZE" =~ ^0x[[:xdigit:]]+$ ]]; then
                return 1
        fi
        for addr in "${LISTOFADDR[@]}"; do
                if [[ ! "$addr" =~ ^0x[[:xdigit:]]{4,16}$ ]]; then
                        return 1
                fi
        done
        for size in "${LISTOFSIZE[@]}"; do
                if [[ ! "$size" =~ ^0x[[:xdigit:]]+$ ]]; then
                        return 1
                fi
        done
        return 0
}

function extract_variables_from_binary(){
        # A failed candidate may have populated variables; restart mapping.
        j=0
        ARC4_MASK=0
        ARC4_TRACKED=0
        TRACKED_KEY_ADDR=""
        TRACKED_KEY_SIZE=""
        ARC4_HARDENING=0
        ARC4_VAR_COUNT=14
        HARDENING_TEXT_ADDR=""
        HARDENING_TEXT_SIZE=""
        HARDENING_DATA_ADDR=""
        HARDENING_DATA_SIZE=""
        echo "[*] Extracting each args address and size for the arc4() calls with address [0x$CALLADDR]..."
        : > "$CALLADDRFILE"
        : > "$CALLSIZEFILE"
: > "$GAPFILE"
        i=2
        # Match the complete call target, not a longer prefixed address.
        CALL_PATTERN="(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?${CALLADDR}([^[:xdigit:]]|$)"
        # shc >= 3.9.8 adds arc4(&mask, 8) as first call, an 8-byte
        # stack variable skipped only with that exact signature first;
        # any other 15-call shape fails by name instead of guessing.
        run_with_timeout "$GREP" -a -icE "$CALL_PATTERN" -- "$DUMPFILE" > "$WORKDIR/arc4-call-count.txt"
        check_scan_timeout "arc4 call scan" "$DUMPFILE_SOURCE" "$?"
        ARC4_CALL_COUNT=$(<"$WORKDIR/arc4-call-count.txt")
        if [ "$ARC4_CALL_COUNT" -eq 15 ]; then
                run_with_timeout "$GREP" -a -iB 6 -m 1 -E "$CALL_PATTERN" -- "$DUMPFILE" > "$WORKDIR/mask-context.txt"
                check_scan_timeout "mask signature scan" "$DUMPFILE_SOURCE" "$?"
                if "$GREP" -a -qiE 'lea[[:space:]]+-?0[xX][[:xdigit:]]+\(%(rbp|rsp)\)' "$WORKDIR/mask-context.txt" && "$GREP" -a -qiE 'mov[[:space:]]+\$0[xX]8[[:space:]]*,[[:space:]]*%esi([^[:alnum:]]|$)' "$WORKDIR/mask-context.txt"; then
                        ARC4_MASK=1
                        echo "[*] shc >= 3.9.8 mask call identified as the first arc4() call; skipping it."
                elif extract_tracked_arguments; then
                        # Tracked set was complete and exact, or rejected.
                        ARC4_MASK=1
                        ARC4_TRACKED=1
                        echo "[*] shc >= 3.9.8 mask call identified by register tracking as the first arc4() call; skipping it."
                else
                        echo "[-] Ambiguous ARC4 call count 15 without the shc >= 3.9.8 mask signature as first call [0x$CALLADDR]." >&2
                        return 1
                fi
        elif [ "$ARC4_CALL_COUNT" -eq 12 ]; then
                # -H accepted only with the full generator signature.
                if verify_hardening_signature; then
                        ARC4_MASK=1
                        ARC4_HARDENING=1
                        ARC4_VAR_COUNT=12
                        echo "[*] shc -H hardening layout identified; text argument taken from the arc4_hardrun call."
                else
                        echo "[-] Ambiguous ARC4 call count 12 without the shc -H hardening signature [0x$CALLADDR]." >&2
                        return 1
                fi
        elif [ "$ARC4_CALL_COUNT" -ne 14 ]; then
                echo "[-] Unsupported ARC4 call count $ARC4_CALL_COUNT for address [0x$CALLADDR]; expected 14 (classic), 15 (shc >= 3.9.8 mask) or 12 (shc -H hardening)." >&2
                return 1
        fi
        # 14 classic variables, or 11 msg1..opts under -H.
        local arc4_list_count=$ARC4_VAR_COUNT
        if [ "$ARC4_HARDENING" -eq 1 ]; then
                arc4_list_count=11
        fi
        # Address list. Size-register lines are excluded: a large size
        # immediate has enough hex digits to look like an address.
        while [[ $ARC4_TRACKED -eq 0 && $($WC -l < "$CALLADDRFILE") -lt $arc4_list_count ]]; do
                run_with_timeout "$GREP" -a -iB "$i" -E "$CALL_PATTERN" -- "$DUMPFILE" | "$GREP" -a -ivE "$CALL_PATTERN" | "$GREP" -a -ivE '\$0[xX][[:xdigit:]]+[[:space:]]*,[[:space:]]*%(e|r)?si([^[:alnum:]]|$)|(^|[[:space:]])(e|r)?si[[:space:]]*,[[:space:]]*0[xX]' | extract_argument_addresses > "$CALLADDRFILE"
                check_scan_timeout "arc4 argument address scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
                if [[ $($WC -l < "$CALLADDRFILE") -gt $arc4_list_count ]]; then
                        echo "[-] Ambiguous ARC4 argument addresses: more than $arc4_list_count candidates." >&2
                        return 1
                fi
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Unable to extract addresses of $arc4_list_count arc4 args with ARC4 address call [0x$CALLADDR] from object dump: [$(display_value "$DUMPFILE_SOURCE")]" >&2
                        return 1
                fi
        done

        i=3
                # Size list.
        while [[ $ARC4_TRACKED -eq 0 && $($WC -l < "$CALLSIZEFILE") -lt $arc4_list_count ]]; do
                # Sizes can need 7 hex digits, so exclude the known
                # argument addresses and let the size cap judge the rest.
                # With the mask verified, drop its leading 0x8 size; if it
                # is absent the count stays 15 and ambiguity fails by name.
                run_with_timeout "$GREP" -a -iB "$i" -E "$CALL_PATTERN" -- "$DUMPFILE" | "$GREP" -a -ivE "$CALL_PATTERN" | "$GREP" -a -ivE '\$0[xX][[:xdigit:]]+[[:space:]]*,[[:space:]]*%(e|r)?di([^[:alnum:]]|$)|(^|[[:space:]])(e|r)?di[[:space:]]*,[[:space:]]*0[xX]' | "$GREP" -a -Eio "0[xX][[:xdigit:]]+([,]|$)" | "$GREP" -a -Eio "0[xX][[:xdigit:]]+" | "$TR" "[:upper:]" "[:lower:]" | run_with_timeout "$AWK" 'NR == FNR { address[$0] = 1; next } !($0 in address)' "$CALLADDRFILE" - | "$AWK" -v mask="$ARC4_MASK" 'mask && NR == 1 && $0 == "0x8" { next } { print }' > "$CALLSIZEFILE"
                check_scan_timeout "arc4 argument size scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
                if [[ $($WC -l < "$CALLSIZEFILE") -gt $arc4_list_count ]]; then
                        echo "[-] Ambiguous ARC4 argument sizes: more than $arc4_list_count candidates." >&2
                        return 1
                fi
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Unable to extract sizes of $arc4_list_count arc4 args with ARC4 address call [0x$CALLADDR] from object dump: [$(display_value "$DUMPFILE_SOURCE")]" >&2
                        return 1
                fi
        done

        # Under -H the 12th variable is text; tst2/chk2 are verified
        # against data[] gaps by the generated engine.
        if [ "$ARC4_TRACKED" -eq 0 ]; then
                mapfile -t LISTOFADDR < "$CALLADDRFILE"
                mapfile -t LISTOFSIZE < "$CALLSIZEFILE"
        fi
        if [ "$ARC4_HARDENING" -eq 1 ]; then
                LISTOFADDR+=("$HARDENING_TEXT_ADDR")
                LISTOFSIZE+=("$HARDENING_TEXT_SIZE")
                VAR_TST2_Z="0x13"
                VAR_CHK2_Z="0x13"
                # Placeholder arrays so the classic branch compiles.
                VAR_TST2='\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                VAR_CHK2='\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        fi
        if [ "${#LISTOFADDR[@]}" -ne "$ARC4_VAR_COUNT" ] || [ "${#LISTOFSIZE[@]}" -ne "$ARC4_VAR_COUNT" ]; then
                echo "[-] Incomplete ARC4 argument extraction (addresses: ${#LISTOFADDR[@]}, sizes: ${#LISTOFSIZE[@]})." >&2
                return 1
        fi
        # Fields are distinct data[] slices; several collapsing onto
        # one base is an extraction-shape failure, not a hypothesis.
        if [ "$(printf '%s\n' "${LISTOFADDR[@]}" | "$SORT" | "$UNIQ" | "$WC" -l)" -lt $((ARC4_VAR_COUNT - 1)) ]; then
                echo "[-] Ambiguous ARC4 argument addresses: field addresses collapsed onto one base." >&2
                return 1
        fi
        for (( x = 0; x < ${#LISTOFADDR[*]}; x = x+1 ))
        do
                i=${LISTOFADDR[$x],,}
                NBYTES=${LISTOFSIZE[$x],,}
                if [[ "$i" =~ ^0x[[:xdigit:]]{17,}$ ]]; then
                        echo "[-] ARC4 argument address exceeds $MAX_ADDRESS_HEX_DIGITS hexadecimal digits." >&2
                        return 1
                fi
                if [[ ! "$i" =~ ^0x[[:xdigit:]]{4,16}$ || ! "$NBYTES" =~ ^0x[[:xdigit:]]+$ ]]; then
                        echo "[-] Invalid address or size in ARC4 argument list." >&2
                        return 1
                fi
                # Bound hex text before Bash arithmetic.
                if [ "${#NBYTES}" -gt 18 ]; then
                        echo "[-] ARC4 argument size representation is too large." >&2
                        return 1
                fi
                NBYTES_VALUE=$((NBYTES))
                if [ "$NBYTES_VALUE" -lt 1 ]; then
                        echo "[-] ARC4 argument size is outside the supported range." >&2
                        return 1
                fi
                if [ "$NBYTES_VALUE" -gt "$MAX_TEXT_BYTES" ]; then
                        echo "[-] ARC4 argument size exceeds the $MAX_TEXT_BYTES-byte limit: [$NBYTES] ($NBYTES_VALUE bytes)." >&2
                        # Fatal: no candidate makes an over-cap argument fit.
                        return 2
                fi
        echo -e "\t[$x] Working with var address at offset [$i] ($NBYTES bytes)"
        # Extract the variable bytes from the string dump: locate the
        # line and column for the address, merge lines when the value
        # spans a line boundary, cut to the exact byte count.
        KEY=$(printf '%s\n' "$i" | "$CUT" -d 'x' -f 2)
        NLINES=$((NBYTES / 16 + 2))
        LASTBYTE=$((16#${KEY: -1}))
        # shellcheck disable=SC2016
        run_with_timeout "$GREP" -a -A $((NLINES - 1)) -E "^ ${KEY:0:$((${#KEY}-1))}0 " -- "$STRINGFILE" | run_with_timeout "$AWK" '{ print $2$3$4$5}' | "$TR" '\n' 'T' | "$SED" -e "s:T::g" > "$WORKDIR/string-hex.txt"
        check_scan_timeout "string dump scan" "$STRINGFILE_SOURCE" "${PIPESTATUS[@]}"
        STRING=$(<"$WORKDIR/string-hex.txt")
	STRING=${STRING:$((2 * LASTBYTE))}
        STRING=${STRING:0:$((NBYTES_VALUE * 2))}
        if [[ ! "$STRING" =~ ^[[:xdigit:]]+$ ]] || [ "${#STRING}" -ne "$((NBYTES_VALUE * 2))" ]; then
                echo "[-] Extracted ARC4 argument data is incomplete or malformed in string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                return 1
        fi

        # Encode as \xNN escapes in one awk pass.
        FINALSTRING=$(printf '%s' "$STRING" | hex_to_escaped)
        if [ "${#FINALSTRING}" -ne "$((NBYTES_VALUE * 4))" ]; then
                echo "[-] Failed to encode extracted ARC4 argument data from string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                return 1
        fi

        define_variable
   done
   return 0
}

# Classic variable order: msg1, date, shll, inlo, xecc, lsto, tst1,
# chk1, msg2, rlax, opts, text, tst2, chk2. Under -H, first 12 only.
function define_variable() {
   case "$j" in
   0)   VAR_MSG1=$FINALSTRING
                VAR_MSG1_Z=$NBYTES;;
   1)   VAR_DATE=$FINALSTRING
                VAR_DATE_Z=$NBYTES;;
   2)   VAR_SHLL=$FINALSTRING
                VAR_SHLL_Z=$NBYTES;;
   3)   VAR_INLO=$FINALSTRING
                VAR_INLO_Z=$NBYTES;;
   4)   VAR_XECC=$FINALSTRING
                VAR_XECC_Z=$NBYTES;;
   5)   VAR_LSTO=$FINALSTRING
                VAR_LSTO_Z=$NBYTES;;
   6)   VAR_TST1=$FINALSTRING
                VAR_TST1_Z=$NBYTES;;
   7)   VAR_CHK1=$FINALSTRING
                VAR_CHK1_Z=$NBYTES;;
   8)   VAR_MSG2=$FINALSTRING
                VAR_MSG2_Z=$NBYTES;;
   9)   VAR_RLAX=$FINALSTRING
                VAR_RLAX_Z=$NBYTES;;
   10)  VAR_OPTS=$FINALSTRING
                VAR_OPTS_Z=$NBYTES;;
   11)  VAR_TEXT=$FINALSTRING
                VAR_TEXT_Z=$NBYTES;;
   12)  VAR_TST2=$FINALSTRING
                VAR_TST2_Z=$NBYTES;;
   13)  VAR_CHK2=$FINALSTRING
                VAR_CHK2_Z=$NBYTES;;
   esac
   j=$((j + 1))
}

# The password keys the state right before the first classic arc4
# call; with the mask verified, that is the second arc4 call and the
# mask prelude must not be read as the password.
function extract_password_from_binary(){
        echo "[*] Extracting password..."
        # Tracked path already resolved the key arguments.
        KEY_ADDR=$TRACKED_KEY_ADDR
        KEY_SIZE=$TRACKED_KEY_SIZE

        i=5
        while [[ ( -z "$KEY_ADDR" ) || ( -z "$KEY_SIZE" ) ]]; do
                # Context before the first classic call, by line number.
                run_with_timeout "$GREP" -a -inE "$CALL_PATTERN" -- "$DUMPFILE" | "$AWK" -F: -v n=$((ARC4_MASK + 1)) 'NR == n { print $1 }' > "$WORKDIR/call-line.txt"
                check_scan_timeout "password call scan" "$DUMPFILE_SOURCE" "${PIPESTATUS[@]}"
                CALL_LINE=$(<"$WORKDIR/call-line.txt")
                if [[ "$CALL_LINE" =~ ^[0-9]+$ ]]; then
                        CONTEXT_START=$((CALL_LINE - i))
                        if [ "$CONTEXT_START" -lt 1 ]; then
                                CONTEXT_START=1
                        fi
                        "$SED" -n "${CONTEXT_START},$((CALL_LINE - 1))p" -- "$DUMPFILE" > "$CALLFILE"
                else
                        : > "$CALLFILE"
                fi
                KEY_ADDR=$("$GREP" -a -iB 3 -m 1 -E '(^|[[:space:]])call[q]?[[:space:]]' "$CALLFILE" | "$GREP" -a -iE '[[:space:]](mov|lea|add)[[:space:]]' | extract_argument_addresses | "$HEAD" -n 1)
                KEY_SIZE=$("$GREP" -a -iB 3 -m 1 -E '(^|[[:space:]])call[q]?[[:space:]]' "$CALLFILE" | "$GREP" -a -i mov | "$GREP" -a -iv "$KEY_ADDR" | "$GREP" -a -iv movb | "$GREP" -a -oEi "0[xX][[:xdigit:]]+" | "$HEAD" -n 1)
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Error, function call previous first call of arc4() hasn't been identified in object dump: [$(display_value "$DUMPFILE_SOURCE")]" >&2
                        exit_error
                fi
        done
        # Normalize hex operands before matching string-dump offsets.
        KEY_ADDR=${KEY_ADDR,,}
        KEY_SIZE=${KEY_SIZE,,}
        echo -e "\t[+] PWD size found : [$KEY_SIZE]"
        if [[ "$KEY_ADDR" =~ ^0x[[:xdigit:]]{17,}$ ]]; then
                echo "[-] Extracted password address exceeds $MAX_ADDRESS_HEX_DIGITS hexadecimal digits." >&2
                exit_error
        fi
        if [[ ! "$KEY_ADDR" =~ ^0x[[:xdigit:]]{4,16}$ || ! "$KEY_SIZE" =~ ^0x[[:xdigit:]]+$ ]]; then
                echo "[-] Extracted password address or size is invalid." >&2
                exit_error
        fi
        # Bound hex text before Bash arithmetic.
        if [ "${#KEY_SIZE}" -gt 18 ]; then
                echo "[-] Extracted password size representation is too large." >&2
                exit_error
        fi
        KEY_SIZE_VALUE=$((KEY_SIZE))
        if [ "$KEY_SIZE_VALUE" -lt 1 ] || [ "$KEY_SIZE_VALUE" -gt 1048576 ]; then
                echo "[-] Extracted password size is outside the supported range." >&2
                exit_error
        fi

        KEY=$(echo "$KEY_ADDR" | "$CUT" -d "x" -f 2)
        NLINES=$((KEY_SIZE / 16 + 2))
        LASTBYTE="0x${KEY:$((${#KEY}-1))}"
        # Extract password bytes from the string dump.
        # shellcheck disable=SC2016
        run_with_timeout "$GREP" -a -A $((NLINES - 1)) -E "^ ${KEY:0:$((${#KEY}-1))}0 " -- "$STRINGFILE" | run_with_timeout "$AWK" '{ print $2$3$4$5}' | "$TR" '\n' 'T' | "$SED" -e "s:T::g" > "$WORKDIR/string-hex.txt"
        check_scan_timeout "string dump scan" "$STRINGFILE_SOURCE" "${PIPESTATUS[@]}"
        STRING=$(<"$WORKDIR/string-hex.txt")
        STRING=${STRING:$((2 * LASTBYTE))}
        STRING=${STRING:0:$((KEY_SIZE_VALUE * 2))}
        if [[ ! "$STRING" =~ ^[[:xdigit:]]+$ ]] || [ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]; then
                echo "[-] Extracted password data is incomplete or malformed in string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                exit_error
        fi
        # Encode password as \xNN escapes in one awk pass.
        FINALSTRING=$(printf '%s' "$STRING" | hex_to_escaped)
        if [ "${#FINALSTRING}" -ne "$((KEY_SIZE_VALUE * 4))" ]; then
                echo "[-] Failed to encode extracted password data from string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                exit_error
        fi
        VAR_PSWD=$FINALSTRING
}

# Print $2 bytes at address $1 from the string dump as \xNN escapes,
# exact-length validated; returns 1 on malformed or short data.
function extract_string_bytes(){
        local addr=${1,,} size=$2 key nlines lastbyte hex
        key=$(printf '%s' "$addr" | "$CUT" -d 'x' -f 2)
        nlines=$((size / 16 + 2))
        lastbyte=$((16#${key: -1}))
        run_with_timeout "$GREP" -a -A $((nlines - 1)) -E "^ ${key:0:$((${#key}-1))}0 " -- "$STRINGFILE" | run_with_timeout "$AWK" '{ print $2$3$4$5}' | "$TR" '\n' 'T' | "$SED" -e "s:T::g" > "$WORKDIR/string-hex.txt"
        check_scan_timeout "string dump scan" "$STRINGFILE_SOURCE" "${PIPESTATUS[@]}"
        hex=$(<"$WORKDIR/string-hex.txt")
        hex=${hex:$((2 * lastbyte))}
        hex=${hex:0:$((size * 2))}
        if [[ ! "$hex" =~ ^[[:xdigit:]]+$ ]] || [ "${#hex}" -ne "$((size * 2))" ]; then
                return 1
        fi
        printf '%s' "$hex" | hex_to_escaped
}

# Under -H, tst2/chk2 stay in data[] with no call site. Validate the
# known fields lie inside data[] without overlap and write the gap
# bytes for the engine to search for the expected ciphertext, so the
# second integrity check still fails by name on a wrong hypothesis.
function prepare_hardening_gaps(){
        local data_base data_size data_end cursor gap_start gap_size
        local gap_index=0 gap_total=0 escaped
        local -a intervals=() sorted=()
        local start end size i
        if [ "${#HARDENING_DATA_SIZE}" -gt 18 ]; then
                echo "[-] Hardening data size representation is too large." >&2
                return 1
        fi
        data_base=$((HARDENING_DATA_ADDR))
        data_size=$((HARDENING_DATA_SIZE))
        if [ "$data_size" -lt 1 ] || [ "$data_size" -gt $((MAX_TEXT_BYTES + 4194304)) ]; then
                echo "[-] Hardening data size is outside the supported range: [$HARDENING_DATA_SIZE] ($data_size bytes)." >&2
                return 1
        fi
        data_end=$((data_base + data_size))
        for ((i = 0; i < ${#LISTOFADDR[@]}; i++)); do
                start=$((${LISTOFADDR[$i]}))
                size=$((${LISTOFSIZE[$i]}))
                intervals+=("$start $((start + size))")
        done
        intervals+=("$((KEY_ADDR)) $((KEY_ADDR + KEY_SIZE_VALUE))")
        mapfile -t sorted < <(printf '%s\n' "${intervals[@]}" | LC_ALL=C "$SORT" -n)
        : > "$GAPFILE"
        cursor=$data_base
        for i in "${sorted[@]}"; do
                start=${i%% *}
                end=${i##* }
                if [ "$start" -lt "$data_base" ] || [ "$end" -gt "$data_end" ] || [ "$start" -lt "$cursor" ]; then
                        echo "[-] Ambiguous hardening layout: extracted field outside data[] or overlapping another field." >&2
                        return 1
                fi
                if [ "$start" -gt "$cursor" ]; then
                        gap_start=$cursor
                        gap_size=$((start - cursor))
                        gap_total=$((gap_total + gap_size))
                        if [ "$gap_total" -gt "$MAX_TEXT_BYTES" ]; then
                                echo "[-] Hardening data gaps exceed the $MAX_TEXT_BYTES-byte limit." >&2
                                return 1
                        fi
                        escaped=$(extract_string_bytes "$(printf '0x%x' "$gap_start")" "$gap_size") || {
                                echo "[-] Hardening data gap is incomplete or malformed in string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                                return 1
                        }
                        if [ "${#escaped}" -ne "$((gap_size * 4))" ]; then
                                echo "[-] Failed to encode hardening data gap from string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                                return 1
                        fi
                        printf 'static char data_gap_%d [] = "%s";\n' "$gap_index" "$escaped" >> "$GAPFILE"
                        gap_index=$((gap_index + 1))
                fi
                cursor=$end
        done
        if [ "$cursor" -lt "$data_end" ]; then
                gap_size=$((data_end - cursor))
                gap_total=$((gap_total + gap_size))
                if [ "$gap_total" -gt "$MAX_TEXT_BYTES" ]; then
                        echo "[-] Hardening data gaps exceed the $MAX_TEXT_BYTES-byte limit." >&2
                        return 1
                fi
                escaped=$(extract_string_bytes "$(printf '0x%x' "$cursor")" "$gap_size") || {
                        echo "[-] Hardening data gap is incomplete or malformed in string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                        return 1
                }
                if [ "${#escaped}" -ne "$((gap_size * 4))" ]; then
                        echo "[-] Failed to encode hardening data gap from string dump: [$(display_value "$STRINGFILE_SOURCE")]" >&2
                        return 1
                fi
                printf 'static char data_gap_%d [] = "%s";\n' "$gap_index" "$escaped" >> "$GAPFILE"
                gap_index=$((gap_index + 1))
        fi
        if [ "$gap_index" -eq 0 ]; then
                echo "[-] Ambiguous hardening layout: no unaccounted data[] gap for tst2/chk2." >&2
                return 1
        fi
        {
                printf 'static const struct { const char *ptr; unsigned long len; } data_gaps [] = {\n'
                for ((i = 0; i < gap_index; i++)); do
                        printf '\t{ data_gap_%d, sizeof(data_gap_%d) - 1 },\n' "$i" "$i"
                done
                printf '};\n'
        } >> "$GAPFILE"
        return 0
}

# Append the decryption engine populated with extracted variables;
# the generated program prints the recovered source, never runs it.
function generic_file(){
"$CAT" > "${TMPBINARY}.c" << EOF || return 1
#define msg1_z $VAR_MSG1_Z
#define date_z $VAR_DATE_Z
#define shll_z $VAR_SHLL_Z
#define inlo_z $VAR_INLO_Z
#define xecc_z $VAR_XECC_Z
#define lsto_z $VAR_LSTO_Z
#define tst1_z $VAR_TST1_Z
#define chk1_z $VAR_CHK1_Z
#define msg2_z $VAR_MSG2_Z
#define rlax_z $VAR_RLAX_Z
#define opts_z $VAR_OPTS_Z
#define text_z $VAR_TEXT_Z
#define tst2_z $VAR_TST2_Z
#define chk2_z $VAR_CHK2_Z
#define pswd_z $KEY_SIZE

static char msg1 [] = "$VAR_MSG1";
static char date [] = "$VAR_DATE";
static char shll [] = "$VAR_SHLL";
static char inlo [] = "$VAR_INLO";
static char xecc [] = "$VAR_XECC";
static char lsto [] = "$VAR_LSTO";
static char tst1 [] = "$VAR_TST1";
static char chk1 [] = "$VAR_CHK1";
static char msg2 [] = "$VAR_MSG2";
static char rlax [] = "$VAR_RLAX";
static char opts [] = "$VAR_OPTS";
static char text [] = "$VAR_TEXT";
static char tst2 [] = "$VAR_TST2";
static char chk2 [] = "$VAR_CHK2";
static char pswd [] = "$VAR_PSWD";
static int hardening_extraction = $ARC4_HARDENING;
EOF
if [ "$ARC4_HARDENING" -eq 1 ]; then
        "$CAT" -- "$GAPFILE" >> "${TMPBINARY}.c" || return 1
else
        printf 'static char data_gap_0 [] = "";\nstatic const struct { const char *ptr; unsigned long len; } data_gaps [] = { { data_gap_0, 0 } };\n' >> "${TMPBINARY}.c" || return 1
fi
"$CAT" >> "${TMPBINARY}.c" << EOF || return 1

/* rtc.c */

#include <sys/stat.h>
#include <sys/types.h>

#include <stdio.h>
#include <string.h>

/* 'Alleged RC4' */

static unsigned char stte[256], indx, jndx, kndx;

/*
 * Reset arc4 stte.
 */
void stte_0(void)
{
        indx = jndx = kndx = 0;
        do {
                stte[indx] = indx;
        } while (++indx);
}

/*
 * Set key. Can be used more than once.
 */
void key(void * str, int len)
{
        unsigned char tmp, * ptr = (unsigned char *)str;
        while (len > 0) {
                do {
                        tmp = stte[indx];
                        kndx += tmp;
                        kndx += ptr[(int)indx % len];
                        stte[indx] = stte[kndx];
                        stte[kndx] = tmp;
                } while (++indx);
                if (len <= 256)
                        break;
                ptr += 256;
                len -= 256;
        }
}

/*
 * Crypt data.
 */
void arc4(void * str, int len)
{
        unsigned char tmp, * ptr = (unsigned char *)str;
        while (len > 0) {
                indx++;
                tmp = stte[indx];
                jndx += tmp;
                stte[indx] = stte[jndx];
                stte[jndx] = tmp;
                tmp += stte[indx];
                *ptr ^= stte[tmp];
                ptr++;
                len--;
        }
}

/* End of ARC4 */

/*
 * Key with file invariants.
 */
int key_with_file(char * file)
{
        struct stat statf[1];
        struct stat control[1];

        if (stat(file, statf) < 0)
                return -1;

        /* Turn on stable fields */
        memset(control, 0, sizeof(control));
        control->st_ino = statf->st_ino;
        control->st_dev = statf->st_dev;
        control->st_rdev = statf->st_rdev;
        control->st_uid = statf->st_uid;
        control->st_gid = statf->st_gid;
        control->st_size = statf->st_size;
        control->st_mtime = statf->st_mtime;
        control->st_ctime = statf->st_ctime;
        key(control, sizeof(control));
        return 0;
}

/* Search the unaccounted data[] gaps (shc -H only) for an expected
 * ciphertext. Returns its address, or NULL. The exclude pointer
 * keeps tst2 and chk2 from matching the same bytes. */
static const char *find_in_data_gaps(const char *needle, unsigned long needle_len,
                                     const char *exclude)
{
        unsigned long g, off;
        for (g = 0; g < sizeof(data_gaps) / sizeof(data_gaps[0]); g++) {
                if (data_gaps[g].len < needle_len)
                        continue;
                for (off = 0; off + needle_len <= data_gaps[g].len; off++) {
                        const char *at = data_gaps[g].ptr + off;
                        if (at != exclude && memcmp(at, needle, needle_len) == 0)
                                return at;
                }
        }
        return NULL;
}

int xsh(void)
{
        stte_0();
        key(pswd, pswd_z);
        arc4(msg1, msg1_z);
        arc4(date, date_z);
        //if (date[0] && date[0]<time(NULL))
        //        return msg1;
        arc4(shll, shll_z);
        arc4(inlo, inlo_z);
        arc4(xecc, xecc_z);
        arc4(lsto, lsto_z);
        arc4(tst1, tst1_z);
        key(tst1, tst1_z);
        arc4(chk1, chk1_z);
        if ((chk1_z != tst1_z) || memcmp(tst1, chk1, tst1_z)) {
                fprintf(stderr, "Decryption integrity check failed.\\n");
                return 10;
        }

        arc4(msg2, msg2_z);
        arc4(rlax, rlax_z);
        if (!rlax[0] && key_with_file(shll)) {
                fprintf(stderr, "Required file invariant check failed.\\n");
                return 10;
        }
        arc4(opts, opts_z);
        arc4(text, text_z);
        if (hardening_extraction) {
                /* shc -H: tst2/chk2 have no call site (dead after
                 * exit(0) in the generator runtime), but their
                 * ciphertext is still in data[]. The generator
                 * encrypts tst2 = chk2 = "shell has changed!" right
                 * after text, rekeying with that plaintext between
                 * them, so the expected ciphertext under the
                 * recovered keystream must be present in the
                 * unaccounted data[] gaps, at two distinct places.
                 * This is the second integrity check, not a bypass:
                 * a wrong hypothesis fails here by name. */
                char tst2_plain[] = "shell has changed!";
                char expected[sizeof(tst2_plain)];
                const char *tst2_found;
                const char *chk2_found;
                memcpy(expected, tst2_plain, sizeof(expected));
                arc4(expected, (int)sizeof(expected));
                tst2_found = find_in_data_gaps(expected, sizeof(expected), NULL);
                key(tst2_plain, (int)sizeof(tst2_plain));
                memcpy(expected, tst2_plain, sizeof(expected));
                arc4(expected, (int)sizeof(expected));
                chk2_found = find_in_data_gaps(expected, sizeof(expected), tst2_found);
                if (!tst2_found || !chk2_found) {
                        fprintf(stderr, "Decrypted source integrity check failed.\\n");
                        return 10;
                }
        } else {
                arc4(tst2, tst2_z);
                key(tst2, tst2_z);
                arc4(chk2, chk2_z);
                if ((chk2_z != tst2_z) || memcmp(tst2, chk2, tst2_z)) {
                        fprintf(stderr, "Decrypted source integrity check failed.\\n");
                        return 10;
                }
        }
        if (text_z < 1 || text[text_z - 1] != '\\0') {
                fprintf(stderr, "Decrypted source is missing its NUL terminator.\\n");
                return 10;
        }
        if (fwrite(text, 1, (size_t)(text_z - 1), stdout) != (size_t)(text_z - 1) ||
                ferror(stdout)) {
                fprintf(stderr, "Unable to write recovered source.\\n");
                return 11;
        }
        return 0;
}

int main(void)
{
        return xsh();
}
EOF
}

# Manual option parser: no eval, no GNU getopt, hostile arguments are
# only data. Permutation and --opt=value kept; abbreviation unsupported,
# repeated value option is an error. Parsing precedes any temp/toolchain need.
function set_value_option(){
        local option_name=$1 option_value=$2
        if [ -z "$option_value" ]; then
                exit_usage "Empty value for option: [$option_name]"
        fi
        case "$option_name" in
                -a|--arc4)
                        if [ "$SEEN_ARC4" -eq 1 ]; then
                                exit_usage "Repeated option: [$option_name]"
                        fi
                        SEEN_ARC4=1
                        CALLADDR=$option_value
                        ;;
                -d|--dumpfile)
                        if [ "$SEEN_DUMPFILE" -eq 1 ]; then
                                exit_usage "Repeated option: [$option_name]"
                        fi
                        SEEN_DUMPFILE=1
                        DUMPFILE=$option_value
                        ;;
                -s|--stringfile)
                        if [ "$SEEN_STRINGFILE" -eq 1 ]; then
                                exit_usage "Repeated option: [$option_name]"
                        fi
                        SEEN_STRINGFILE=1
                        STRINGFILE=$option_value
                        ;;
                -o|--outputfile)
                        if [ "$SEEN_OUTPUTFILE" -eq 1 ]; then
                                exit_usage "Repeated option: [$option_name]"
                        fi
                        SEEN_OUTPUTFILE=1
                        OUTPUTFILE=$option_value
                        ;;
        esac
}

while [ "$#" -gt 0 ]; do
        case "$1" in
                --)
                        shift
                        while [ "$#" -gt 0 ]; do
                                OPERANDS+=("$1")
                                shift
                        done
                        ;;
                --help)
                        if [ -z "$CLI_ACTION" ]; then
                                CLI_ACTION=help
                        fi
                        shift
                        ;;
                --version)
                        if [ -z "$CLI_ACTION" ]; then
                                CLI_ACTION=version
                        fi
                        shift
                        ;;
                --arc4|--dumpfile|--stringfile|--outputfile)
                        if [ "$#" -lt 2 ]; then
                                exit_usage "Missing value for option: [$1]"
                        fi
                        set_value_option "$1" "$2"
                        shift 2
                        ;;
                --arc4=*|--dumpfile=*|--stringfile=*|--outputfile=*)
                        set_value_option "${1%%=*}" "${1#*=}"
                        shift
                        ;;
                --*)
                        exit_usage "Unknown option: [$(display_value "$1")]"
                        ;;
                -)
                        OPERANDS+=("$1")
                        shift
                        ;;
                -*)
                        SHORT_CLUSTER=${1#-}
                        shift
                        while [ -n "$SHORT_CLUSTER" ]; do
                                SHORT_OPTION=${SHORT_CLUSTER:0:1}
                                SHORT_REST=${SHORT_CLUSTER:1}
                                case "$SHORT_OPTION" in
                                        h)
                                                if [ -z "$CLI_ACTION" ]; then
                                                        CLI_ACTION=help
                                                fi
                                                SHORT_CLUSTER=$SHORT_REST
                                                ;;
                                        a|d|s|o)
                                                if [ -n "$SHORT_REST" ]; then
                                                        set_value_option "-$SHORT_OPTION" "$SHORT_REST"
                                                elif [ "$#" -ge 1 ]; then
                                                        set_value_option "-$SHORT_OPTION" "$1"
                                                        shift
                                                else
                                                        exit_usage "Missing value for option: [-$SHORT_OPTION]"
                                                fi
                                                SHORT_CLUSTER=""
                                                ;;
                                        *)
                                                exit_usage "Unknown option: [-$SHORT_OPTION]"
                                                ;;
                                esac
                        done
                        ;;
                *)
                        OPERANDS+=("$1")
                        shift
                        ;;
        esac
done

if [ "$CLI_ACTION" = "help" ]; then
        banner
        usage
        exit 0
fi
if [ "$CLI_ACTION" = "version" ]; then
        printf 'UnSHc %s\n' "$VERSION"
        exit 0
fi
if [ "${#OPERANDS[@]}" -eq 0 ]; then
        exit_usage "Missing input file. Type -h or --help for how to use it"
fi
if [ "${#OPERANDS[@]}" -gt 1 ]; then
        exit_usage "Unexpected extra argument: [$(display_value "${OPERANDS[1]}")]"
fi
BINARY=${OPERANDS[0]}
if [ -n "$CALLADDR" ] && { [[ ! "$CALLADDR" =~ ^[[:xdigit:]]+$ ]] || [ "${#CALLADDR}" -gt 16 ]; }; then
        exit_usage "Invalid ARC4 offset. Use up to 16 hexadecimal digits without the 0x prefix."
fi
# Normalize user offset to lowercase hex.
if [ -n "$CALLADDR" ]; then
        CALLADDR=${CALLADDR,,}
fi

banner
if [ "$SEEN_ARC4" -eq 1 ]; then
        echo "[+] ARC4() offset function call address specified [0x$(display_value "$CALLADDR")]"
fi
if [ "$SEEN_DUMPFILE" -eq 1 ]; then
        echo "[+] Object dump file specified [$(display_value "$DUMPFILE")]"
fi
if [ "$SEEN_STRINGFILE" -eq 1 ]; then
        echo "[+] String dump file specified [$(display_value "$STRINGFILE")]"
fi
if [ "$SEEN_OUTPUTFILE" -eq 1 ]; then
        echo "[+] Output file name specified [$(display_value "$OUTPUTFILE")]"
fi
echo "[*] Input file name to decrypt [$(display_value "$BINARY")]"

for bootstrap_command in MKTEMP RM; do
        if [ -z "${!bootstrap_command}" ]; then
                echo "[-] Error, required command not found: ${bootstrap_command,,}" >&2
                exit 1
        fi
done
TEMP_WORKDIR=$("$MKTEMP" -d -- "${TMPDIR:-/tmp}/unshc.XXXXXX") || {
        echo "[-] Error, cannot create private temporary directory" >&2
        exit 1
}
# Register the directory before resolving it, so the trap owns it.
WORKDIR=$TEMP_WORKDIR
WORKDIR=$(cd -- "$TEMP_WORKDIR" && pwd -P) || {
        echo "[-] Error, cannot resolve private temporary directory" >&2
        exit 1
}
TMPBINARY="$WORKDIR/unshc"
CALLFILE="$WORKDIR/calls.txt"
CALLADDRFILE="$WORKDIR/call-addresses.txt"
CALLSIZEFILE="$WORKDIR/call-sizes.txt"
GAPFILE="$WORKDIR/data-gaps.c"
: > "$CALLFILE"
: > "$CALLADDRFILE"
: > "$CALLSIZEFILE"

# Processing needs the toolchain; help/version above did not.
check_binaries

if [ -z "$BINARY" ] || [ ! -f "$BINARY" ] || [ ! -r "$BINARY" ]; then
        echo "[-] Error, input file is missing, not regular, or unreadable: [$(display_value "$BINARY")]" >&2
        exit_error
fi
# Snapshot the input once; everything below reads the snapshot.
SNAPSHOT_BINARY="$WORKDIR/input.snapshot"
snapshot_file "$BINARY" "$SNAPSHOT_BINARY" "$MAX_INPUT_BYTES" "input file"
if [ -z "$DUMPFILE" ]; then
        DUMPFILE="$WORKDIR/objdump.txt"
        # Diagnostics name the user input, never the temporary path.
        DUMPFILE_SOURCE=$BINARY
else
        if [ ! -f "$DUMPFILE" ] || [ ! -r "$DUMPFILE" ]; then
                echo "[-] Object dump file is missing or unreadable: [$(display_value "$DUMPFILE")]" >&2
                exit_error
        fi
        DUMPFILE_SOURCE=$DUMPFILE
        DUMPFILE="$WORKDIR/supplied-objdump.txt"
        snapshot_file "$DUMPFILE_SOURCE" "$DUMPFILE" "$MAX_DUMP_BYTES" "object dump file"
fi
if [ -z "$STRINGFILE" ]; then
        STRINGFILE="$WORKDIR/strings.txt"
        STRINGFILE_SOURCE=$BINARY
else
        if [ ! -f "$STRINGFILE" ] || [ ! -r "$STRINGFILE" ]; then
                echo "[-] String dump file is missing or unreadable: [$(display_value "$STRINGFILE")]" >&2
                exit_error
        fi
        STRINGFILE_SOURCE=$STRINGFILE
        STRINGFILE="$WORKDIR/supplied-strings.txt"
        snapshot_file "$STRINGFILE_SOURCE" "$STRINGFILE" "$MAX_DUMP_BYTES" "string dump file"
fi

# Fill dumps from objdump of the encrypted script.
generate_dump

# Find arc4 candidates by call count, retrieve each one's arguments.
c=1
if [ -z "$CALLADDR" ]; then
	# Try candidates until extraction succeeds; restart mapping each time.
        FOUND_ARC4=0
        while [ "$FOUND_ARC4" -ne 1 ]; do
		extract_arc4_call_addr "$c"
                extract_variables_from_binary
                EXTRACT_STATUS=$?
                if [ "$EXTRACT_STATUS" -eq 0 ]; then
                        FOUND_ARC4=1
                elif [ "$EXTRACT_STATUS" -eq 2 ]; then
                        exit_error
                else
                        c=$((c + 1))
                fi
        done
else
	extract_variables_from_binary || exit_error
fi

# Retrieve password from the call before the first arc4 call.
extract_password_from_binary

# Under -H, collect data[] gaps for the second integrity check.
if [ "$ARC4_HARDENING" -eq 1 ]; then
        prepare_hardening_gaps || exit_error
fi

# Generate the decryption C source; a write failure is named here.
generic_file || {
        echo "[-] Error generating the temporary C source: [$(display_value "${TMPBINARY}.c")]" >&2
        exit_error
}

# Compile the decryption program.
run_with_timeout "$GCC" -Wall -Wextra -Wformat=2 -Werror -o "$TMPBINARY" "${TMPBINARY}.c" 2>"$WORKDIR/gcc.log"
GCC_STATUS=$?
if [ "$GCC_STATUS" -eq 124 ]; then
        echo "[-] Error, C compiler timed out after ${PROCESS_TIMEOUT_SECONDS}s:" >&2
        "$SED" -n '1,120p' "$WORKDIR/gcc.log" >&2
        exit_error
fi
if [ "$GCC_STATUS" -ne 0 ]; then
        echo "[-] Error compiling the temporary C source:" >&2
        "$SED" -n '1,120p' "$WORKDIR/gcc.log" >&2
        exit_error
fi
if [ -s "$WORKDIR/gcc.log" ]; then
        echo "[!] C compiler diagnostics:" >&2
        "$SED" -n '1,120p' "$WORKDIR/gcc.log" >&2
fi

echo "[*] Executing [$(display_value "$TMPBINARY")] to decrypt [$(display_value "$BINARY")]"

"$CHMOD" +x "$TMPBINARY" || exit_error
if [ -z "$OUTPUTFILE" ]; then
        OUTPUTFILE="${BINARY%.sh.x}.sh"
fi
if [ -e "$OUTPUTFILE" ] || [ -L "$OUTPUTFILE" ]; then
        echo "[-] Refusing to overwrite existing output file: [$(display_value "$OUTPUTFILE")]" >&2
        exit_error
fi
# Create output directory levels 0700 via umask; never re-permission
# an existing user directory.
case "$OUTPUTFILE" in
        */*)
                OUTPUT_DIR=${OUTPUTFILE%/*}
                if [ -z "$OUTPUT_DIR" ]; then
                        OUTPUT_DIR=/
                fi
                ;;
        *)
                OUTPUT_DIR=.
                ;;
esac
if [ ! -d "$OUTPUT_DIR" ]; then
        if [ -e "$OUTPUT_DIR" ] || [ -L "$OUTPUT_DIR" ]; then
                echo "[-] Output directory is not a directory: [$(display_value "$OUTPUT_DIR")]" >&2
                exit_error
        fi
        if ! (umask 077 && "$MKDIR" -p -- "$OUTPUT_DIR"); then
                echo "[-] Error creating output directory: [$(display_value "$OUTPUT_DIR")]" >&2
                exit_error
        fi
fi
TEMP_OUTPUT=$("$MKTEMP" -- "${OUTPUTFILE}.tmp.XXXXXX") || {
        echo "[-] Error creating temporary output file beside [$(display_value "$OUTPUTFILE")]" >&2
        exit_error
}
# Partial output exists only as trap-registered TEMP_OUTPUT.
run_with_timeout "$TMPBINARY" > "$TEMP_OUTPUT"
DECRYPT_STATUS=$?
if [ "$DECRYPT_STATUS" -eq 124 ]; then
        echo "[-] Decryption program timed out after ${PROCESS_TIMEOUT_SECONDS}s: [$(display_value "$OUTPUTFILE")]" >&2
        exit_error
fi
if [ "$DECRYPT_STATUS" -ne 0 ]; then
        # Name the failed hypothesis. Engine returns 10 for integrity,
        # 11 for write failure; name only the real cause. No backtracking
        # over alternative password/section hypotheses.
        if [ "$DECRYPT_STATUS" -eq 10 ]; then
                echo "[-] Decryption failed at the integrity stage named above, for ARC4 candidate [0x$CALLADDR] with password address [$KEY_ADDR] size [$KEY_SIZE]; no alternative password or string-section hypothesis was tried." >&2
        elif [ "$DECRYPT_STATUS" -eq 11 ]; then
                echo "[-] Decryption failed while writing output: [$(display_value "$OUTPUTFILE")]" >&2
        else
                echo "[-] Decryption program failed with status $DECRYPT_STATUS: [$(display_value "$OUTPUTFILE")]" >&2
        fi
        exit_error
fi
if ! "$MV" -n -- "$TEMP_OUTPUT" "$OUTPUTFILE" || [ -e "$TEMP_OUTPUT" ]; then
        echo "[-] Unable to install output without overwriting an existing path: [$(display_value "$OUTPUTFILE")]" >&2
        exit_error
fi
# Renamed into place: trap must not remove a later file at that path.
TEMP_OUTPUT=""

# Output exists; a failed success message is a reservation, not a retry.
if ! echo "[*] Retrieving initial source code in [$(display_value "$OUTPUTFILE")]" ||
        ! echo "[*] All done!"; then
        echo "[!] Warning, output was created but the success message could not be written: [$(display_value "$OUTPUTFILE")]" >&2
fi
exit 0
