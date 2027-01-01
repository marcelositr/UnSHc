# Development

How to work on UnSHc, test it, and redistribute it. For how the
extractor works, see [architecture.md](architecture.md); for what is
proven, see [compatibility.md](compatibility.md).

## Layout

```
src/unshc.sh        the program (single Bash script, mode 100755)
tests/smoke.sh      the test suite
tests/fixtures/     shc binaries with known plaintexts + provenance
docs/               this documentation
README.md           user-facing presentation
CHANGELOG.md        release history
LICENSE             GPL-3.0
.github/            CI, release and Scorecard workflows, Dependabot
```

## Running the tests

Requirements are the runtime requirements: Linux x86-64, Bash, GNU
objdump, `gcc` with the C library headers (Debian/Ubuntu:
`libc6-dev`), GNU core/text utilities, `diffutils` (the suite uses
`cmp`), and `util-linux` (the suite uses `setsid`). From the repository root:

```shell
bash tests/smoke.sh
```

The suite prints a final `PASS`/`FAIL` line with its count of FAIL
assertion sites (lines that report a failed assertion; looped cases
count once per site, not per iteration).
It covers byte-for-byte recovery of every fixture in
`tests/fixtures/`, named-failure cases (ambiguous layouts, optimized
build, foreign format, oversized and hostile inputs), CLI behaviour
and exit codes, environment hardening, timeouts, and output handling.
A change is not done while any assertion fails, and assertions are
not weakened to make a change pass — if behaviour intentionally
changes, the assertion changes with it and the reason is stated.

`bash -n src/unshc.sh` and ShellCheck at `--severity=warning` are the
static checks; both must stay clean.

## Generating a fixture

Fixtures are produced with the real generator, never hand-forged:

1. Build shc from an official `neurobin/shc` release tag.
2. Run it over a known plaintext script **always with `-r`**. Without
   `-r`, shc binds decryption to `stat` invariants of the shell on
   the generating machine, so the fixture would only extract there
   and fail the second integrity check everywhere else. This is the
   single easiest fixture mistake to make; it has already happened
   once.
3. Never execute the generated binary. UnSHc reads fixtures through
   objdump only; they are stored mode `644`.
4. Record provenance in `tests/fixtures/README.md`: shc version,
   exact flags and `CFLAGS`/`CC`, ELF type, byte size, sha256 of the
   fixture, and the known plaintext with its sha256. For an expiry
   fixture, embed a far-future date and record it, so the fixture
   does not expire the test.
5. Add the smoke case asserting the intended behaviour: byte-for-byte
   recovery against the known plaintext, or a named failure with exit
   `1` and no output file. A limitation is locked in as a fixture
   asserting the current named failure before any work to lift it.

When a new layout must be understood, read the generator's runtime
source (`src/shc.c` in the shc tree) before writing a heuristic. The
`-H` layout looked like a 13/12 call split from the dump alone; the
source showed the 13-call target was `strcmp` and `arc4` had 12 call
sites. Heuristics are structural signatures with the integrity checks
as the gate — never a guess that happens to pass one sample. If no
complete, stable signature exists across variants, the honest outcome
is a declared limit with a named diagnostic, as with `-O2` builds.

Third-party `*.sh.x` samples are hostile until proven otherwise: do
not download or process them in a development environment, never
execute the target, and test only in an isolated container with no
network, bringing back output and hashes. Their sources are not cited
in this repository, so a citation can never read as a download
recommendation. A format claim needs structural evidence from the
binary itself, not a writeup about it.

## Conventions

- **English is canonical** in code, identifiers, comments, file
  names, and documentation.
- **Comments state why, not history.** The script keeps a short header
  (what it is, license, credits, where the documentation lives) and
  comments for non-obvious signatures and safety rails. Version
  history, test matrices, and long contracts belong in `docs/` and
  the changelog, not in the code.
- **Fail by name.** Any input outside the proven envelope fails with a
  diagnostic naming the stage and cause, exit `1`, and no output
  file. Never guess, never emit a plausible-looking wrong result, and
  never accept a partial scan.
- **Limits are named constants** at the top of the script. New work
  on untrusted input goes under the same 60-second stage timeout and
  size limits as the existing untrusted-input stages.
- **Executable bit.** `src/unshc.sh` is mode `100755` in git. Verify
  with `git ls-tree HEAD src/unshc.sh` before pushing; some tooling
  silently drops the bit, and the suite executes the script directly.
- **Delivery.** Changes land as reviewable patches/commits, validated
  before commit: smoke first, commit after the pass. Documentation-
  only changes need no local smoke run, but must not contradict the
  proven matrix.
- **Scope.** Linux x86-64, Bash + GNU userland. Other architectures
  and formats are out of scope until there is fixture evidence for
  them; do not claim what is not proven.

## Modifying and redistributing

UnSHc is free software under the **GPL-3.0** (see `LICENSE`), derived
from earlier GPL-3.0 work by Luiz Otavio Duarte (LOD) and Yann CAM.
You may use, study, modify, and redistribute it under the terms of
that license: redistributed copies and derivative works must remain
under GPL-3.0, keep the license text, and preserve the credits to the
original authors in the script header and the README. Changing the
license is not an option the project offers; the lineage is part of
the product.
