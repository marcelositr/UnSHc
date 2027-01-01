# UnSHc — SHc Script Decryptor

```
    •   • •   •  •••• •   •  •••  
    •   • ••  • •     •   • •     
    •   • • • •  •••  ••••• •     
    •   • •  ••     • •   • •     
     •••  •   • ••••  •   •  •••  

UnSHc - SHc Script Decryptor
Version: 1.0.0

Independent development project.
A static recovery tool for SHc-encrypted scripts.

https://github.com/marcelositr/UnSHc
------------------------------

[*] Usage : ./src/unshc.sh [OPTIONS] <file.sh.x>
         -h | --help                          : print this help message
         --version                            : print the version and exit
         -a OFFSET | --arc4 OFFSET            : specify the arc4() offset arbitrarily (without 0x prefix)
         -d DUMPFILE | --dumpfile DUMPFILE    : provide an object dump file (objdump -D script.sh.x > DUMPFILE)
         -s STRFILE | --stringfile STRFILE    : provide a string dump file (objdump -s script.sh.x > STRFILE)
         -o OUTFILE | --outputfile OUTFILE    : indicate the output file name

[*] e.g : 
        ./src/unshc.sh script.sh.x
        ./src/unshc.sh script.sh.x -o script_decrypted.sh
        ./src/unshc.sh script.sh.x -a 400f9b
        ./src/unshc.sh script.sh.x -d /tmp/dumpfile -s /tmp/strfile
        ./src/unshc.sh script.sh.x -a 400f9b -d /tmp/dumpfile -s /tmp/strfile -o script_decrypted.sh
[*] Options may follow the input file; long options accept --opt=value.
[*] Long-option abbreviation is not supported; a repeated value option is an error.
```

UnSHc recovers the original shell script from a binary produced by
[SHc](https://github.com/neurobin/shc), the shell script compiler that
encrypts a script with ARC4 and wraps it in an ELF executable
(conventionally named `*.sh.x`).

The recovery is **static**: UnSHc never executes the input binary. It
reads the binary with `objdump`, locates the ARC4 call sites and their
arguments by structural signature, and decrypts the embedded fields
locally. If the input does not match a known signature, UnSHc fails
with a named error and writes no output — it never guesses and never
produces a plausible-looking wrong result.

## Scope

UnSHc is a Linux **x86-64** tool, written in Bash for a GNU userland.
That is the product's scope, by decision — not a list of missing
features. 32-bit x86, ARM and other architectures, Mach-O binaries,
and BusyBox-only environments are outside that scope and are not
claimed to work.

Within its scope, recovery is proven byte-for-byte against known
scripts, with fixtures in the test suite:

- SHc **3.8.9b, 3.9.2, 3.9.8, 4.0.2 and 4.0.3** — the sampled release
  tags proven by fixture, not every intermediate version — PIE and
  non-PIE.
- shc flags: `-U` (untraceable), `-H` (hardening), `-U -H` combined,
  `-e` (expiration date), and custom `-i`/`-x`/`-l` interpreter options.
- Compiler code generation: gcc default, gcc `-Os`, and clang.

An input outside the proven envelope, or one that matches no known
signature, fails with a named error and no output file. See
[Limits](#limits) for the two limits that apply inside the scope.

## Requirements

- Linux x86-64.
- Bash and a GNU userland: `objdump` (binutils), `gcc` **with the C
  library headers** (UnSHc compiles a small generated C program; on
  Debian/Ubuntu that means `libc6-dev`, which a bare `gcc` install
  with `--no-install-recommends` does not pull in), and the usual GNU
  core utilities (`grep`, `sed`, `awk`, `sort`, `timeout`, …).
  UnSHc is a Bash program, not POSIX `sh`.

The full test suite passes on Debian, Ubuntu, Fedora, Arch Linux, and
openSUSE Tumbleweed, and on Alpine with the GNU userland installed.
The C library is not the deciding factor; a BusyBox-only environment
is outside the scope above.

## Usage

```shell
src/unshc.sh [OPTIONS] <file.sh.x>
```

| Option | Meaning |
|---|---|
| `-h`, `--help` | Print the help message and exit |
| `--version` | Print the version and exit |
| `-a OFFSET`, `--arc4 OFFSET` | Specify the `arc4()` offset manually (hex, without the `0x` prefix) |
| `-d DUMPFILE`, `--dumpfile DUMPFILE` | Provide an object dump file (`objdump -D script.sh.x > DUMPFILE`) |
| `-s STRFILE`, `--stringfile STRFILE` | Provide a string dump file (`objdump -s script.sh.x > STRFILE`) |
| `-o OUTFILE`, `--outputfile OUTFILE` | Output file name |

Options may follow the input file, and long options accept
`--opt=value`. Long-option abbreviation is not supported, and a
repeated value option is an error. `-h`/`--help` and `--version` are
actions, not value options: the first one given wins, and extra
operands alongside them are ignored.

Examples:

```shell
src/unshc.sh script.sh.x
src/unshc.sh script.sh.x -o script_decrypted.sh
src/unshc.sh script.sh.x -a 400f9b
src/unshc.sh script.sh.x -d /tmp/dumpfile -s /tmp/strfile
src/unshc.sh script.sh.x --outputfile=script_decrypted.sh
```

Without `-o`, the output is the input name with `.sh.x` replaced by
`.sh`. The output file is created with mode `0600` and UnSHc refuses
to overwrite an existing file.

Exit codes: `0` on success (and for `--help`/`--version`), `1` for
operational failures, `2` for usage errors.

Treat any `*.sh.x` you did not produce yourself as hostile: UnSHc
never runs it, but the recovered script is untrusted code — read it
before you ever execute it.

## Limits

Two limits apply inside the scope declared above:

- **Optimized builds that inline `arc4()` are not recoverable.** If
  the binary was compiled with optimization that inlines `arc4()`
  (for example `CFLAGS=-O2` or `-O3`, or optimized clang), there is
  no call signature left to find. UnSHc names this probable cause in
  its error and writes nothing.
- **One hypothesis.** UnSHc follows the single password/section
  hypothesis the structural signature identifies; an ambiguous shape
  or a failed integrity check is reported by name instead of trying
  alternatives.

Two behaviours are worth knowing, and neither is a limit of the
product:

- **Binaries built without shc's `-r` flag** are tied to the machine
  that produced them, by shc's design. Away from that machine, no
  extractor can undo that from the binary alone.
- **Named resource ceilings are protection.** Oversized inputs,
  dumps, or extracted text are refused by name rather than truncated
  silently, and every stage that processes untrusted input — dumps,
  scans, snapshots, compilation — runs under a timeout.

## Documentation

Technical documentation — architecture, the proven compatibility
matrix, and development/redistribution notes — lives in
[`docs/`](docs/).

## License

UnSHc is free software under the **GPL-3.0**; see
[`LICENSE`](LICENSE).

## Credits

UnSHc stands on earlier work, credited with respect:

- **Luiz Otavio Duarte (LOD)** — original idea and first UnSHc.
- **Yann CAM** — updated and modernized the original tool.
- **Francisco Javier Rosales Garcia** — author of SHc, the compiler
  whose output UnSHc reads; the modern shc line is maintained at
  [neurobin/shc](https://github.com/neurobin/shc).

This project continues that lineage under the same GPL-3.0 license.
