# Fixture provenance

## Legacy fixture

The oldest fixture in the suite, carried over from the original
project's sample and kept as the known-plaintext case for the classic
14-call layout. No fixture binary was ever executed; it is stored
mode 644 and only read through objdump.

| Fixture | Origin | ELF | Bytes | sha256 |
|---|---|---|---|---|
| `legacy-3.8.9b.sh.x` | SHc 3.8.9b-era sample from the original project | non-PIE x86-64 | 11440 | `93eb10f64800c8c9c56b98ec1bc4d30f09f156298529e175f3e2066c69cbb475` |
| `legacy.sh` | known plaintext of the fixture above | — | 193 | `560e23149e8c40448a091f8abdd3bf567e11db4c5acc12c696b75e90ac35e011` |

The plaintext `legacy.sh` is byte-identical to the script recovered
from the third-party field sample recorded in
`docs/compatibility.md` (same sha256). That sample is therefore
close-lineage evidence, not an independent plaintext.

## Modern shc / PIE fixtures

Generated 2027-01-01 by compiling shc from the official
`neurobin/shc` release tags (3.9.2, 3.9.8, 4.0.2, 4.0.3) with
GCC 13.3.0 / binutils 2.42 on x86_64, and running each shc with
`-r` over the known plaintext in `fixture.sh` (123 bytes,
sha256 `4d860eae1cde449de83e669fe7e3c3d08f05ad9b67074982ce0e9d51acff9ffd`).
No fixture binary was ever executed; they are stored mode 644 and
only read by `src/unshc.sh` through objdump.

The `-r` (redistributable) flag is required for a fixture: without
it, shc binds decryption to `stat` invariants of the shell binary
on the generating machine (`key_with_file`), so extraction only
succeeds on that same machine and fails the second integrity
check anywhere else. That machine binding is a property of
non-`-r` shc output, not something an extractor can undo from
the binary alone; the first modern fixtures lacked `-r` and were
regenerated for exactly that reason.

| Fixture | shc | Build | ELF | Bytes | sha256 |
|---|---|---|---|---|---|
| `pie-3.9.2.sh.x` | 3.9.2 | `-r`, default flags | PIE x86-64 | 15160 | `712cfff88549b705cbfb08586c5708fedbc2858bebd29c24f6757fb25f7af002` |
| `mask-3.9.8-nopie.sh.x` | 3.9.8 | `-r`, `CFLAGS=-no-pie -fno-pie` | non-PIE x86-64 | 15392 | `f2913fe3c6e1198f1559ea5fac473088c65bfd63f4cc642d4eb9d7f0e678e3b6` |
| `mask-4.0.2-nopie.sh.x` | 4.0.2 | `-r`, `CFLAGS=-no-pie -fno-pie` | non-PIE x86-64 | 15408 | `42a9f0531a28b54a41d122fe505899c1c85ccb7e7b234244aa3f199055f6f53c` |
| `modern-4.0.3-pie.sh.x` | 4.0.3 | `-r`, default flags | PIE x86-64 | 15232 | `65fb13f0c33ec90e6b21455df051248976e4f9ffc369137c33bf059e61c56d6d` |

Purpose: isolate the two modern-format causes. `pie-3.9.2` has the
classic 14 arc4 calls but PIE `lea disp(%rip)` argument loads;
the `mask-*` fixtures are non-PIE but shc >= 3.9.8 emits 15 arc4
calls (the extra `mask` call); `modern-4.0.3-pie` combines both,
as a present-day default build does.

Current behavior: all four fixtures are recovered byte-for-byte.
`pie-3.9.2` via RIP-relative lea targets; the three
mask fixtures via the mask signature, which accepts the 15th arc4 call only
when its structural signature -- first call, 8-byte stack variable
loaded with a stack lea -- identifies it as the shc >= 3.9.8
`arc4(&mask, sizeof(mask))` prelude call, and skips exactly that
call. Any other 15-call shape fails by name. The smoke suite
asserts byte-for-byte recovery of `fixture.sh` for each fixture.

## Flag matrix fixtures

Generated 2027-01-01 with shc 4.0.3 from the official `neurobin/shc`
tag, always `-r`, PIE x86-64, over `fixture.sh` -- except the `-H`
fixtures, which require an `sh` shebang and use `fixture-sh.sh`
(113 bytes, same body, sha256
`421cd9b84faefd4dc2d1740fa50daac426db9c85c9269182e3366f3dad23e52c`).
No fixture binary was ever executed. These lock in the flag-matrix
behavior: the recoverable layouts recover byte-for-byte, the rest
fail by name with no output file.

| Fixture | Build | Bytes | sha256 | Current behavior |
|---|---|---|---|---|
| `untraceable-4.0.3-pie.sh.x` | `shc -U -r` | 19368 | `ac834c086b74c3389887f3ab5e645ff5857af5d5838a221039f9afbab3c81adf` | recovers byte-for-byte |
| `expiry-4.0.3-pie.sh.x` | `shc -e 31/12/2099 -r` | 15240 | `ac1fbcc4fc2483b8e31b9f8b78111be97d2950c7e959ca253a203865cd8cc1b5` | recovers byte-for-byte |
| `custom-exec-4.0.3-pie.sh.x` | `shc -i -e -x 'exec(%s,@ARGV);' -l -- -r` | 15168 | `82190d48b5e03df014612fe3dad8505b206df4a5f71992d541f1c28e1d6c8abd` | recovers byte-for-byte |
| `hardening-4.0.3-pie.sh.x` | `shc -H -r` | 28232 | `6aafeabd0adf4d392b74c0aa335abc46cb20b2097c82fe4ee6238bdd031d5a27` | recovers `fixture-sh.sh` byte-for-byte |
| `untraceable-hardening-4.0.3-pie.sh.x` | `shc -U -H -r` | 28328 | `bf3dd2e565aae45ed228b01f87b546abb7d71d31285ffbd8ded0c42f5c2a08eb` | recovers `fixture-sh.sh` byte-for-byte |
| `opt-o2-4.0.3-pie.sh.x` | `CFLAGS=-O2 shc -r` | 19296 | `39b5d00edd336edb7b3be75477762c0e865242e45b5ebe6e98a01129ecb16140` | named failure: arc4 inlined, no call sites |
| `opt-os-4.0.3-pie.sh.x` | `CFLAGS=-Os shc -r` | 15224 | `4786add437c6a51acc365b49fb0f8ca9068f0d506a015568f8c752603a849c4f` | recovers byte-for-byte |
| `clang-4.0.3-pie.sh.x` | `CC=clang shc -r` (clang 23.1.8) | 15472 | `ac97617a647b92d5d1da8719e7fcc26c12c402d64c7c1ed809c0d448e4ada3fb` | recovers byte-for-byte |
| `negative-shellc.sh.x` | shellc (chenzhch, public source) over `fixture.sh` | 51944 | `4bee3e2921f45711fa6033e2993b4dc454399baaecd6c9481be8a1e35b69f132` | named failure: foreign format |

The expiry date 31/12/2099 is embedded in the binary and recorded
here so the fixture does not expire the test; regenerating with a
different date changes the hash. The ssc negative control did not
build in this environment and is deferred; shellc covers the point.

The `-H` layout, from the generator runtime in shc 4.0.3
`src/shc.c`: `xsh()` decrypts msg1..opts through 11 `arc4()` calls,
then calls `arc4_hardrun(text, text_z)` and `exit(0)`; the
`arc4(text)`/`arc4(tst2)`/`arc4(chk2)` after that exit are dead code
the compiler removes. With the mask prelude call in `chkenv()`,
`arc4` has exactly 12 call sites -- the 13-call target in these
binaries is `strcmp` from the `hardening()` allowlist. Extraction
requires the full signature (mask first call, `arc4_hardrun(text)`
then `exit(0)` after the 12th call, `key(&data, sizeof(data))` /
`key(&mask, ...)` prelude before the first call) and verifies the
second integrity pair against the unaccounted gaps of `data[]`,
where the tst2/chk2 ciphertext remains. A bare 12-call count fails
by name.

The clang and `-Os` layouts: clang materializes each
`data[]` field as a RIP-relative `lea` of the array base immediately
followed by one `add $imm` on the same register; that exact pairing
is summed, and the 14 field addresses must be pairwise distinct.
gcc `-Os` hoists `&mask` and field bases into callee-saved registers
reused across call sites, so no context window around a call holds
the signature; extraction then falls back to register tracking over
the dump (static / stack-derived / unknown per register) and
accepts only a complete set -- stack mask first with size 8, 14
static fields, static password from the preceding `key` call --
with the double integrity check still as the gate. Any other
15-call shape fails by name with no output.

The `-O2` layout is a declared limit, not an extraction
path: gcc `-O2` inlines `arc4()` into `xsh()` (and `stte_0()` /
the mask call into `chkenv()`), so no arc4 call sites remain.
The inlined loops expose only part of the field set in a stable
shape -- larger fields as `lea field` plus `lea size(%reg)` end
pointers, small fields unrolled into single-byte rip-relative
xor stores, one field as a counter loop, end pointers sometimes
materialized as absolute addresses -- and the shapes change again
under `-O3`, clang `-O2`, `-H`/`-U` combinations and custom
`-i`/`-x`/`-l`/`-e` values. No complete structural signature
survived those variants, so extraction refuses by name and the
diagnostic states the likely cause (optimized build with arc4
inlined, or a foreign format). The same refusal covers `-O3`
and clang optimized builds.
