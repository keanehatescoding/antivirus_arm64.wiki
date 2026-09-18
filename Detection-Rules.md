# Detection Rules (`rules/`, `corpus/`)

Everything on this page is the **userspace** detection engine — what `avd`
loads and how it decides. The kernel module's own detections (exact hash
lookup, behavioral counters) are separate: see
[Kernel Module](Kernel-Module) and
[Behavioral Heuristics](Behavioral-Heuristics).

`avd` loads every `*.yar`/`*.yara` file in the rules directory at startup, so
adding a rule file needs no wiring — just restart the daemon.

## Weighted scoring

No single rule match convicts. `avd` sums the `weight` meta of every matching
rule and reports MALICIOUS only at `MALICIOUS_SCORE_THRESHOLD` (**100**), with
one exception: a rule carrying `override = true` convicts alone regardless of
the score.

This exists because per-rule conviction did not survive contact with a real
system. Before weighted scoring, `heuristics.yar` killed `zsh`, `sh` and
`uwsm` — each of which happened to import one flagged API.

Two subtleties:

- **Compound rules are scored once.** `Imports_Ptrace` and
  `Imports_Memfd_Create` are `private` rules, so a file importing both scores
  40 (the compound `Multiple_Suspicious_Imports` alone), not 15 + 15 + 40 = 70.
  The double-count was issue #14; the fix is pinned by
  `tests/test_regression_10_14.sh`.
- **The `override` tier is small on purpose**, and membership was decided by
  verification against real samples, not by how convincing a rule sounds.

## `rules/heuristics.yar` — API imports

Uses YARA's `elf` module to read the dynamic symbol table rather than raw
string matching, so it fires on a genuine import instead of the name appearing
anywhere in the file. Every individual rule here is still a weak signal.

| Rule | Weight | Note |
|---|---:|---|
| `Imports_Ptrace` *(private)* | 15 | debuggers use it legitimately; so does anti-debugging and injection |
| `Imports_Memfd_Create` *(private)* | 15 | `systemd` and some package managers use it; so does fileless exec |
| `Imports_Dlopen` | 5 | extremely common; a compound-rule building block, not meaningful alone |
| `Imports_Mprotect` | 10 | JITs and language runtimes need it; so does marking shellcode executable |
| `Multiple_Suspicious_Imports` | 40 | ptrace **and** memfd_create together |

**Expect false positives here and demonstrate them deliberately.** `strace`
and a debugger both match `Imports_Ptrace`. That is the point of the later
layers: nothing above convicts alone.

## `rules/elf_analysis.yar` — structural

Every rule here was verified against a genuinely packed binary (UPX 4.2.2),
not a synthetic case.

| Rule | Weight | `override` | Note |
|---|---:|:-:|---|
| `No_Section_Headers` | 55 | ✅ | legitimate compilers always emit them; UPX and friends strip them |
| `Executable_Stack` | 55 | ✅ | `GNU_STACK` marked executable — ancient toolchain or deliberately weakened |
| `Has_RWX_Segment` | 40 | — | a `PT_LOAD` segment both writable and executable; violates W^X |
| `Entry_Point_Outside_Text` | 30 | — | entry outside `.text`, or no `.text` at all |

`Entry_Point_Outside_Text`'s weight is deliberately the lowest in the file:
it is the one rule here **confirmed** to false-positive on a real binary
(`uwsm`). `Has_RWX_Segment` stays purely additive too — it was verified
against a real sample but was not re-evaluated for override status, and
"verified as a true positive on one sample" is not the same claim as "safe to
convict on alone."

Note that `No_Section_Headers` and `Entry_Point_Outside_Text` both fire on a
UPX-packed binary for the *same* underlying reason: with section headers
stripped there is no `.text` to check the entry point against.

## `rules/entropy.yar` — Shannon entropy

| Rule | Weight | Checks |
|---|---:|---|
| `High_Overall_Entropy` | 55 | whole-file entropy ≥ 7.0 |
| `High_Entropy_Section` | 45 | any one section's entropy unusually high |

The 7.0 threshold was measured, not guessed — `/bin/ls` sits around 5.9,
random bytes approach 8.0.

The two rules are complementary rather than redundant, and their combined
weight is what convicts: `High_Overall_Entropy` catches packers that strip
section headers (UPX in default mode), `High_Entropy_Section` catches ones
that keep them and hide a payload in a section. Neither alone covers both.

A real UPX-packed sample produces `No_Section_Headers` +
`Entry_Point_Outside_Text` + `High_Overall_Entropy` together, which clears
100 comfortably. That is the corroboration model working as intended.

## `tests/fixtures/test.yar` is not a rule file

It lives under `tests/fixtures/`, **not** `rules/`, specifically so no install
glob can pick it up. Its `Suspicious_Shell_Reverse_Shell_String` rule matches
the literal string `/bin/sh -i` at `weight = 100, override = true`, which
would quarantine legitimate scripts on every fresh install (issue #86).
`userspace/avd/Makefile` lists production rule files explicitly and
`packaging/arch/PKGBUILD`'s `backup=()` array references none of it.

`override = true` *is* right for that file, in a way it usually isn't: those
are deterministic test fixtures meant to definitively trigger, not
probabilistic heuristics. Compare the careful, selective override tier in
`elf_analysis.yar`. It also deliberately does not duplicate the EICAR SHA-256
signature already seeded in `av/main.c` — the point is to prove the YARA path
works independently of hash lookup.

## Fuzzy hashing (`corpus/`)

Consulted only on a YARA miss, and in a fixed order: **ssdeep first, then
TLSH**. This is the one layer that catches a file modified specifically to
break an exact hash: a recompile or a few appended bytes produces a completely
different SHA-256 but a near-identical fuzzy hash.

| Corpus | Algorithm | Direction | Threshold |
|---|---|---|---|
| `corpus/fuzzy_hashes.txt` | ssdeep | **similarity**, higher = closer, 0–100 | `FUZZY_MATCH_THRESHOLD` ≥ 60 |
| `corpus/tlsh_hashes.txt` | TLSH | **distance**, lower = closer, 0 = identical | `TLSH_MATCH_MAX_DIFF` ≤ 30 |

The two thresholds run in **opposite directions** — that is the single easiest
thing to get wrong when reading the code.

Both are `hash,name` per line, and both seed entries are test fixtures, not
real malware. Two corpora rather than one shared file because the hash formats
and the comparison semantics are not interchangeable.

TLSH's 30 was calibrated against real measurements: a small compiled binary
versus that same binary with a few trailing bytes appended measured **diff 10**;
an unrelated small binary measured **diff 43**. 30 sits with margin on both
sides of that gap.

TLSH is implemented from scratch in pure C rather than linked — see
[avd Daemon](avd-Daemon#why-tlsh-is-vendored-pure-c).

## A note on every threshold here

`MALICIOUS_SCORE_THRESHOLD`, `FUZZY_MATCH_THRESHOLD`, `TLSH_MATCH_MAX_DIFF`,
the 7.0/8.0 entropy cutoffs and every individual `weight` are **starting
points calibrated against a handful of samples — not values tuned against a
real malware corpus.** They were each measured rather than guessed, and the
reasoning is in the source comments next to each one, but nothing here has
been validated at corpus scale. Revisit them the moment you have real samples
to test against.

Adversarial testing against these very rules, including what gets past them:
[Evasion Findings](Evasion-Findings). Step-by-step reproductions of each layer:
[Testing](Testing#manual-walkthroughs).
