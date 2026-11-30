# UnSHc

UnSHc is a Bash-based utility for recovering the original shell source from
legacy SHc-encrypted `.sh.x` binaries.

It is intended for analysis and recovery of binaries you are authorized to
inspect. It is not a general-purpose decompiler and does not support every
SHc version or every architecture.

## Compatibility

The extraction logic targets the classic SHc binary layout used by older
releases. The repository's automated functional test uses the bundled
SHc 3.8.9b ELF fixture on x86-64, with both the default GNU `objdump`
disassembly and Intel-syntax disassembly.

This test does **not** establish compatibility with every SHc build, compiler,
linker, architecture, or operating system. In particular, SHc 4.0.3 introduced
substantial structural and kernel-assisted security changes; binaries produced
with that generation are not currently supported by this extraction method.

The historical project also has separate architecture-specific variants:
- [UnSHc-MIPS](https://github.com/fffonion/UnSHc-MIPS)
- [UnSHc-ARM](https://github.com/cliffalbert/UnSHc-arm)

## Requirements

- GNU/Linux
- Bash 4 or newer
- GNU Binutils (`objdump`)
- GCC
- Standard command-line utilities: `grep`, `coreutils`, `sed`, and `awk`
  (including `getopt`, `mktemp`, and `mv`)

The script checks for its required commands before processing an input file.

## Usage

```text
./latest/unshc.sh [OPTIONS] <file.sh.x>

Options:
  -h, --help                 Show help
  -a, --arc4 OFFSET          Specify the ARC4 call offset (hex, without 0x)
  -d, --dumpfile FILE        Use an existing objdump disassembly
  -s, --stringfile FILE      Use an existing objdump string dump
  -o, --outputfile FILE      Set the recovered source output path
```

Examples:

Recover source using automatically generated dumps:

```sh
./latest/unshc.sh sample/test.sh.x
```

Choose an explicit output path:

```sh
./latest/unshc.sh sample/test.sh.x --outputfile recovered.sh
```

Provide dumps generated separately:

```sh
objdump -D sample/test.sh.x > disassembly.txt
objdump -s sample/test.sh.x > strings.txt
./latest/unshc.sh sample/test.sh.x --dumpfile disassembly.txt \
  --stringfile strings.txt --outputfile recovered.sh
```

The default output name is derived from the input name by removing the
`.sh.x` suffix and appending `.sh`. Existing output paths are not
overwritten.

UnSHc compiles and runs a temporary C decryption engine generated from the
extracted binary data. The recovered shell source is written as output; it is
not executed by that engine. Treat unknown input binaries and supplied dump
files as untrusted, and perform analysis in an appropriately isolated
environment.

## Development

The active modernization work takes place on the
`work/unshc-modernization` branch. The original 0.8 implementation is
preserved in `release/unshc-0.8.sh`; historical snapshots remain under
`release/`.

Run the local checks with:

```sh
bash -n latest/unshc.sh
bash -n release/unshc-0.8.sh
bash -n tests/smoke.sh
shellcheck --external-sources --severity=warning latest/unshc.sh tests/smoke.sh
bash tests/smoke.sh
```

The GitHub Actions workflow runs these checks on pushes to `master` and
`work/**` branches, and on pull requests.

## Background

SHc (Shell Script Compiler) was created by Francisco Javier Rosales Garcia.
UnSHc is based on the original recovery work by Luiz Otavio Duarte (LOD),
with later updates by Yann CAM.

- [SHc project](http://www.datsi.fi.upm.es/~frosal/)
- [Original UnSHc project page](https://www.asafety.fr/unshc-the-shc-decrypter/)
