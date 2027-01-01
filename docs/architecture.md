# UnSHc architecture

UnSHc recovers the shell script embedded in an SHc-produced binary
(`*.sh.x`) without ever executing that binary. It is one Bash program,
`src/unshc.sh`, running on a GNU userland. This document describes how
the extraction works, the structural signatures it trusts, and the
safety rails around untrusted input. For what is proven to work, see
[compatibility.md](compatibility.md); for working on the code, see
[development.md](development.md).

## The SHc format, briefly

SHc encrypts a script with ARC4 and generates a small C runtime. The
encrypted fields — messages, shell path, interpreter options, two
integrity pairs, and the script text itself — are slices of one static
`data[]` array, laid out in random order with random padding. At run
time the runtime keys ARC4 with an embedded password and decrypts the
fields in a fixed order, checking the integrity pairs along the way.

That fixed decryption order is the anchor UnSHc relies on: in the
generated code, `arc4(field, size)` is called once per field, in a
known sequence. If UnSHc can find those call sites, the argument
address and size of each call, and the password passed to the `key()`
call just before the first one, it can read the ciphertext out of the
binary and replay the decryption itself.

## Extraction pipeline

1. **Snapshot.** The input binary and any user-supplied dumps are
   copied once into a private work directory, under the size limits
   below. Only the snapshots are processed, so replacing or editing
   the originals after the snapshot cannot desynchronize extraction.
   A file whose size changes while being snapshotted is detected and
   refused by name; the check is size-only, so a same-size swap
   during the copy itself is not detected.
2. **Dumps.** `objdump -D` (disassembly) and `objdump -s` (section
   contents) are produced from the snapshot, unless the user supplies
   dump files with `-d`/`-s`. Dump generation is cut off at the size
   limit while it runs, not after.
3. **Candidate search.** Call targets in the disassembly are counted.
   A target called exactly 14, 15, or 12 times is a candidate `arc4()`
   address, subject to the signature rules below. Candidates are
   tried in order, at most 128 of them. The call count is computed
   once per run and cached, not recomputed per candidate.
4. **Argument extraction.** For a candidate, the address and size
   argument of each call site are read from the instructions before
   the call. The password address and size come from the `key()` call
   immediately before the first classic `arc4()` call. Field bytes are
   then read out of the string dump.
5. **Decryption.** The extracted fields, password, and sizes are
   embedded as `\xNN` escapes in a small generated C program that
   replays the ARC4 key schedule and decryption in the generator's
   field order. It is compiled with `gcc` and run inside the private
   work directory.
6. **Integrity gate.** The generated program verifies both integrity
   pairs from the SHc runtime before writing anything. Only if both
   pass is the recovered text installed as the output file. Any
   failure — wrong candidate, wrong password hypothesis, tampered
   field — fails with a named error and no output file. UnSHc never
   emits a plausible-looking wrong result.

Dump parsing forces grep text mode (`-a`): a dump containing NUL or
other binary bytes still yields its matches instead of a silent
"binary file matches".

## Structural signatures

A call count alone is never trusted. Each layout must match its full
signature, or extraction fails by name.

### Classic layout — 14 calls

SHc up to 3.9.2 calls `arc4()` 14 times, once per field. Argument
addresses are absolute immediates in non-PIE code
(`mov $0x60242f,%edi`).

### Mask layout — 15 calls (shc ≥ 3.9.8)

From shc 3.9.8, the runtime first calls `arc4(&mask, sizeof(mask))`
in a prelude, before the decryption state is reset and keyed with the
password. That makes 15 call sites. The extra call is skipped only
when its signature identifies it exactly: it is the first call, its
address argument is an 8-byte stack variable loaded with a stack
`lea`, and its size argument is `0x8`. The password is then read
before the second call — the mask prelude keys other data and must
not be read as the password. A 15-call layout without that signature
fails as ambiguous.

### Hardening layout — 12 calls (`-H`)

With shc's `-H` flag the runtime decrypts the first 11 fields, then
calls `arc4_hardrun(text, text_z)` and `exit(0)`. The `arc4(text)`,
`arc4(tst2)`, and `arc4(chk2)` calls after that exit are dead code the
compiler removes. So `arc4` has exactly 12 call sites — the mask
prelude plus 11 — and the 13-call target in such a binary is `strcmp`
from the hardening allowlist, not `arc4`.

12-call candidates are tried only when no 14/15 candidate exists, and
only with the complete signature, all of it:

1. the first `arc4` call is the mask signature (stack `lea`, size 8);
2. the call right after the 12th `arc4` call is a different target
   (`arc4_hardrun`) set up with a static address and a size — the
   `(text, text_z)` pair — followed by the `exit(0)` shape;
3. before the first `arc4` call, the prelude keys the data array:
   `key(&data, sizeof(data))`, then `key(&mask, sizeof(mask))`, then
   `arc4(&mask, ...)`, the two `key` calls sharing one target distinct
   from `arc4`.

Under `-H`, the second integrity pair (`tst2`/`chk2`) has no call
site, so it cannot be extracted like the other fields. Its ciphertext
still sits in the unaccounted gaps of `data[]`, between the known
fields and the random padding. UnSHc validates that every known field
lies inside `data[]` without overlap, then has the generated program
search the gap bytes for the expected `tst2`/`chk2` ciphertext under
the recovered keystream. A wrong password, candidate, or
file-invariant hypothesis therefore still fails the second integrity
check by name, with no output — the same guarantee the classic layout
gets from its call sites.

### PIE argument loads

PIE code loads field addresses with a RIP-relative `lea`
(`lea 0x2902(%rip),%rax`). The effective target is recomputed from the
instruction itself: instruction address + instruction length in bytes
(counted from the objdump byte column) + signed displacement. The
target printed in the objdump comment is deliberately not trusted.
Lines whose address or displacement is too wide for exact arithmetic
yield nothing, so the caller fails by name instead of guessing. Only
AT&T syntax is parsed, which is what the generated dump uses.

### Clang base-plus-offset

Clang materializes a field of the `data[]` array as base plus offset:
a RIP-relative `lea` of the array base immediately followed by one
`add $imm` on the same register. That exact pairing — adjacent lines,
same destination register, single `add` — is summed. Any other shape
leaves the bare `lea` target standing, and a context separator or a
call line breaks the pairing, so a `lea` at the end of one context
group never pairs with an `add` from the next. The 14 field addresses
must be pairwise distinct.

### gcc `-Os` register hoisting

Optimized-for-size code keeps the mask address and field bases in
callee-saved registers loaded once and reused across call sites, so no
fixed context window around a call contains the signature. When the
context-based mask signature fails on a 15-call candidate, UnSHc falls
back to a register-tracking pass over the dump: per register it tracks
only three facts — a static address/immediate, a stack-derived
address, or unknown — understanding `lea` forms, `mov` immediates and
register moves, and `add` immediates; every other write makes the
destination unknown. At each `arc4` call it records the tracked
argument pair. The result is accepted only as a complete set: first
call stack-derived with size 8 (the mask), then 14 distinct static
field addresses with sizes, plus a static password pair from the
preceding `key` call. The double integrity check remains the gate.

## Safety rails

The input is treated as hostile throughout.

- **Named resource limits.** Input binary 64 MiB, each dump 256 MiB,
  each extracted ARC4 argument (script text included) 16 MiB, at most
  128 candidates. Exceeding a limit is a named error, never silent
  truncation or unbounded work. Dump generation is cut off during
  production.
- **Timeouts.** Every stage that processes untrusted input —
  objdump, gcc, the generated program, snapshot copies, and every
  dump scan pipeline — runs under a 60-second timeout. Small local
  file operations on controlled paths (`stat`, `chmod`, `mv`,
  `mkdir`, `mktemp`) run without one. A scan that times out fails by name; a partial
  scan is never accepted.
- **Controlled environment.** `PATH` is fixed to the standard system
  directories and the locale is pinned. Every script variable is
  initialized, so an exported value changes nothing. Loader and
  compiler injection variables (`LD_PRELOAD`, `C_INCLUDE_PATH`,
  `LIBRARY_PATH`, …) are unset before any child runs, as are shell
  variables that alter parsing, and exported functions shadowing
  builtins are dropped. What ran before the first line — `BASH_ENV`
  and exported Bash functions in general — cannot be undone from
  inside; a fully hostile environment still requires `env -i` by the
  caller.
- **Private work directory.** Created mode `0700` under `TMPDIR`.
  Handled errors and `SIGHUP`/`SIGINT`/`SIGTERM` clean it up, along
  with the temporary output beside the destination. `SIGKILL` and
  power loss cannot be trapped and may leave both behind; see
  [compatibility.md](compatibility.md).
- **Output handling.** The recovered script is written to a temporary
  file beside the destination and installed without overwriting an
  existing file, mode `0600`, non-executable, without `fsync`. A
  missing output directory is created level by level at `0700`;
  existing directories are never re-permissioned.
- **CLI parsing.** Options are parsed by hand: no `eval`, no GNU
  getopt. Permutation is kept (options may follow the input file) and
  long options accept `--opt=value`, but long-option abbreviation is
  not supported and a repeated value option is an error, not
  last-wins. `--help` and `--version` create no temporary directory
  and require no toolchain. User-supplied names echoed in messages
  have control characters escaped, so a hostile filename cannot forge
  terminal output or log lines.
- **Exit codes.** `2` usage error, `0` help/version/success, `1`
  operational error, `129`/`130`/`143` for `SIGHUP`/`SIGINT`/`SIGTERM`.
  The banner goes to stdout on help, success, and operational
  failure (diagnostic on stderr); usage errors print to stderr with
  no banner on stdout.
- **Encoding performance.** Extracted hex is encoded as `\xNN` escapes
  by a single awk `gsub` pass. Earlier per-byte loops were quadratic
  in Bash and pathologically slow under Fedora's gawk 5.4.1; the
  `gsub` form encodes 4 MiB of hex in about 0.3 s and produces
  byte-for-byte the same format, including a trailing odd nibble.

## Declared heuristic limitation

Candidates are tried in order until extraction succeeds, but the
password address/size and the string-dump block are single hypotheses:
there is no backtracking over alternative password or
duplicated-section hypotheses. If the generated program fails an
integrity stage, the diagnostic names the stage, the candidate, and
the password hypothesis used, and states that no alternative was
tried. A variant binary whose layout defeats the heuristic needs the
manual `-a` offset or a hand-corrected supplied dump. A size immediate
numerically equal to one of the argument addresses is likewise
indistinguishable from that address and fails extraction by name,
never silently.
