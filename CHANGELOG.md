# Changelog

## 1.0.0 — 2027-01-01

First release of UnSHc as a maintained product: static recovery of
SHc-encrypted scripts (`*.sh.x`) on Linux x86-64, with Bash and a GNU
userland. The target binary is never executed; extraction either
recovers the script byte for byte, proven by double integrity checks,
or fails with a named error and no output.

### Origin

UnSHc began as an idea by Luiz Otavio Duarte (LOD) and was developed
by Yann CAM, under GPL-3.0, to decrypt scripts encrypted with SHc.
This release keeps that lineage and license, and rebuilds the tool
around a proven contract instead of best-effort guessing.

### What this release proves

- **Formats:** SHc 3.8.9b, 3.9.2, 3.9.8, 4.0.2 and 4.0.3 (sampled
  release tags proven by fixture), x86-64, PIE and non-PIE,
  recovered byte for byte against known sources.
- **Generator flags:** `-r`, `-U`, `-H`, `-U -H`, `-e` expiry and
  custom `-i`/`-x`/`-l` interpreter options.
- **Code generation:** default gcc, gcc `-Os` and clang, including
  the structural signatures each one needs (14-call classic layout,
  15-call `mask` layout from SHc 3.9.8, 12-call `-H` hardening
  layout, RIP-relative `lea` arguments, clang base+offset fields,
  register-held arguments under `-Os`).
- **Environments:** Debian, Ubuntu, Fedora, Arch and openSUSE
  Tumbleweed, plus Alpine with a GNU userland on musl. Plain Alpine
  (BusyBox, no Bash) is outside the scope below: UnSHc does not even
  start there.
- **A third-party sample** was recovered in an isolated container,
  without network and without executing the target, byte-identical
  to its author's original. Its source is deliberately not cited;
  see `docs/compatibility.md`.

### Hardening

- Named resource limits on untrusted input: binary, dumps, candidate
  count, extracted text and address width, enforced during
  production, never by silent truncation.
- Every stage that processes untrusted input — objdump, gcc, the
  generated program, snapshot copies and every dump scan — runs
  under a 60-second timeout; a stalled stage is a named error, never a partial scan
  accepted as complete. Candidate counting is computed once, not
  per candidate.
- Controlled environment: fixed `PATH`, pinned locale, loader and
  compiler injection variables removed, exported functions dropped.
- Input and user-supplied dumps are snapshotted into a private
  work directory, so nothing can swap under the extraction after
  the snapshot; a size change during the copy is refused by name.
- Output is created `0600`, never overwrites an existing file, and
  temporary residue is cleaned on every exit path the process can
  handle; a failed cleanup names the path instead of hiding it.
- Manual CLI parsing with no `eval`: permutation, `--opt=value`,
  attached values and `--` are supported; long-option abbreviation
  and repeated value options are named errors (`--help`/`--version`
  are actions; the first one given wins). Exit codes are 0 for
  success/help/version, 2 for usage errors and 1 for operational
  failures.
- Hex encoding uses a single `gsub` pass instead of per-byte
  printing, after a distribution matrix caught a pathological
  slowdown in one awk release.

### Scope and limits

Scope, by decision: Linux x86-64, Bash and a GNU userland, and the
SHc formats proven above. 32-bit, ARM, Mach-O and BusyBox-only
environments are outside that scope, not missing features.

Two limits apply inside the scope, proven rather than hidden:

- Optimized builds that inline `arc4` (for example `CFLAGS=-O2`,
  `-O3` or optimized clang) leave no reliable anchor: named failure,
  no output.
- One password/string-section hypothesis is tried per candidate;
  an ambiguous shape or an integrity failure names the stage instead
  of guessing further.

By design, not product limits: binaries generated without `-r` are
bound to the generating machine by SHc's design, and no extractor
can undo that from the binary alone; the named resource ceilings
above are protection against untrusted input. `SIGKILL` and power
loss can leave temporary residue; the output file itself is never
left half-written under its final name.

### Project shape

The tree is `src/`, `tests/` and `docs/`, with README, LICENSE and
this changelog at the root. The smoke suite (224 FAIL assertion sites, as counted by the suite
itself) covers
every proven format, every named failure and the hardening above;
see `docs/development.md` for how to run it and how to add a fixture.
