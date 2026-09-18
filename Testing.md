# Testing

Everything here uses the **EICAR antivirus test file** — a standard, harmless
68-byte string every real AV vendor uses for exactly this purpose. It is not
malware; it just has a well-known hash. No real malware samples are used
anywhere in this repo.

> **Run module-dependent tests from a fresh VM snapshot**, especially anything
> touching `handler_pre`/`av_work_fn`.

## `tests/run_all.sh`

```bash
tests/run_all.sh
```

It **self-elevates via `pkexec`** (not `sudo` — see `.githooks/pre-push`'s
header for why) and only on a native aarch64 host, which is the only host where
`av.ko` can actually be `insmod`'d. On anything else it says so and the
module-dependent suites skip loudly rather than silently passing.

Order, and what each one needs:

| Suite | Needs | Checks |
|---|---|---|
| `test_sha256.sh` | nothing | FIPS 180-4 known-answer vectors for `avd/sha256.c` |
| `test_tlsh_core.sh` | nothing | known-answer digests for the hand-ported `avd/tlsh_core.c` |
| `test_avd_sigroute.sh` | nothing | `SIGINT`/`SIGTERM` reach `avd`'s main thread, 50 rounds |
| `test_regression_10_14.sh` | nothing | static source checks pinning the #10/#14 fixes |
| `test_fanotify_exec_gate.sh` | root for its live half | [the exec gate](Fanotify-Exec-Gate#testing) |
| `test_detection.sh` | root, **or** delegates to QEMU | build → load → clean + EICAR → unload |
| `test_sigtable.sh` | **aarch64** + loaded module | the `avctl`/`/proc` protocol: add, list, del, reject malformed |
| `test_avd_socket.sh` | **aarch64** + root | the control socket end to end |
| `test_netlink.sh` | **aarch64** + root | the kernel↔`avd` Generic Netlink channel |

Every script prints a pass/fail count and exits non-zero on any failure, so
they work as a pre-commit/pre-tag gate even without CI.

`test_avd_socket.sh` and `test_netlink.sh` build, load and unload the module
and start and stop `avd` themselves, against a **throwaway quarantine
directory and socket path** — they never touch your real
`/var/lib/av-quarantine` or `/run/avd/control.sock`. `test_avd_socket.sh`
covers `STATUS`/`VERDICTS RECENT` (via `socat`, skipped gracefully if absent),
`avctl scan` on a clean file and on EICAR, and
`quarantine list`/`restore`/`delete`.

Two scripts in `tests/` are deliberately **not** in `run_all.sh`:

- **`tests/test_avctl_timeouts.sh`** — issue #5's regression tests for
  `avctl`'s control-socket timeouts, against three fake servers: a wedged one
  (accepts, never replies) must fail inside the 5 s budget; a **trickle** one
  (one byte per second, never closes) must fail at the 5 s *absolute*
  deadline, because `SO_RCVTIMEO` alone bounds each individual `read()` and
  without the `CLOCK_MONOTONIC` + `poll()` deadline the client could stay
  connected up to the 16 MB response cap; and a well-behaved one must succeed.
  Pure userspace, safe to run standalone.
- **`tests/benchmark.sh`** — see [below](#performance-benchmark).

### Non-aarch64 hosts: the QEMU path

`test_detection.sh` delegates to **`tests/test_detection_qemu.sh`** when
`uname -m` isn't `aarch64`. That cross-compiles `av.ko`
(`CROSS_COMPILE=aarch64-linux-gnu-`) and boot-tests it under
`qemu-system-aarch64 -M virt`, with `tests/qemu-boot/init.c` acting as the
guest's PID 1: `insmod av.ko`, exec a clean file and an EICAR file, check
`dmesg`.

**No root needed** — nothing is ever `insmod`'d into the host kernel. Needs
`aarch64-linux-gnu-gcc`, `qemu-system-aarch64`, `curl`, `cpio`, `sha256sum`
and `gpg` (the kernel tarball's signature is verified), and it tells you the
exact `pacman`/`apt` line if any are missing. The built kernel tree is cached
locally under `tests/qemu-boot/.kernel-cache/`, since a from-scratch arm64
defconfig build takes several minutes and this can run on every push touching
`av/`.

It uses only the newest entry from `.github/kernel-versions.json` — a local
pre-push smoke test, **not** a substitute for CI's full matrix. See
[CI and Packaging](CI-and-Packaging).

`tests/qemu-boot/cold_launcher.c` is a dedicated regression case for issue
#2's cold-pathname bypass, so that gap is reproduced on every CI run rather
than merely documented.

## Evasion tests

```bash
# standalone, no kernel module needed
tests/evasion/test_dynamic_symbol_evasion.sh
tests/evasion/test_fuzzy_evasion.sh
tests/evasion/test_entropy_dilution_evasion.sh
tests/evasion/test_execveat_bypass.sh

# needs the live module and root
sudo insmod av/av.ko
sudo tests/evasion/test_slow_drip_evasion.sh
```

The headline result, worth understanding before anything else: **3 of 4
original techniques evaded their specific target layer, but the layering
itself held.** Evading `entropy.yar` on a padded, packed binary did not evade
`elf_analysis.yar` against the same file. That is the central validation of
treating detection as several independent checks rather than one score, and
the strongest single piece of evidence for that design choice in the project.

`test_execveat_bypass.sh` covers six variants of the `execveat` bypass,
including `memfd_create()` + `AT_EMPTY_PATH` fileless exec — see
[Kernel Module](Kernel-Module#execveat-was-once-a-complete-bypass).

Full write-up, per technique, with before/after: **[Evasion Findings](Evasion-Findings)**.
That document is the deliverable; these scripts are just how to reproduce it.

---

# Manual walkthroughs

## Signature detection

```bash
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.com
chmod +x /tmp/eicar.com
sha256sum /tmp/eicar.com
```

The module seeds the EICAR SHA-256 automatically at load time — no manual step.

```bash
cd userspace/avctl && make
./avctl list

/tmp/eicar.com
dmesg | tail -5     # DETECTED ... - killing
```

Manual management: `avctl add sha256 <hex> "some-name"`, `avctl del`,
`avctl list` — see [avctl CLI](avctl-CLI).

## The kernel↔daemon YARA path

`avd` loads every `*.yar`/`*.yara` in the rules directory at startup and scans
each file that didn't already match a kernel-side signature.

```bash
cd av && make && cd ..
cd userspace/avd && make && cd ../..
sudo insmod av/av.ko
# separate terminal, from the repo root so it finds ./rules:
sudo userspace/avd/avd
```

To prove the YARA path works *independently* of hash lookup, the walkthrough
removes the kernel-side EICAR signature first (`avctl del sha256 <hex>`) so
the file has to reach `avd`. Point `avd` at `tests/fixtures/` for a rule set
that matches the EICAR string —
[`tests/fixtures/test.yar` deliberately does not live in `rules/`](Detection-Rules#testsfixturestestyar-is-not-a-rule-file).

## API import heuristics

```bash
cat > /tmp/ptrace_test.c << 'EOF'
#include <sys/ptrace.h>
#include <stddef.h>
int main(void) { ptrace(PTRACE_ATTACH, 1234, NULL, NULL); return 0; }
EOF
gcc -o /tmp/ptrace_test /tmp/ptrace_test.c

yara rules/heuristics.yar /tmp/ptrace_test   # expect: Imports_Ptrace
yara rules/heuristics.yar /bin/ls            # expect: no output
```

Full round trip works the same as the YARA section above — `heuristics.yar` is
active as soon as `avd` restarts, no wiring needed.

**Expect false positives, and demonstrate them deliberately.** Run `strace`
itself under the loaded module and show it gets flagged, then discuss why
single-heuristic detection isn't production-ready without the corroborating
layers. That is exactly what
[weighted scoring](Detection-Rules#weighted-scoring) exists for.

## ELF structural analysis

Verified against a **genuinely packed binary**, not a synthetic case:

```bash
sudo pacman -S upx          # or: sudo apt-get install -y upx-ucl
upx --best -o /tmp/upx_packed /tmp/ptrace_test

yara rules/elf_analysis.yar /tmp/upx_packed
# expect: No_Section_Headers AND Entry_Point_Outside_Text
# (UPX strips section headers, so there's no .text to check the entry
#  point against - both fire for the same underlying reason)

yara rules/elf_analysis.yar /bin/ls   # expect: no output
```

**Executable stack:**

```bash
gcc -z execstack -o /tmp/execstack_test /tmp/ptrace_test.c
yara -i Executable_Stack rules/elf_analysis.yar /tmp/execstack_test
# expect: Executable_Stack
```

**RWX segment.** `Has_RWX_Segment` checks `PT_LOAD` segments for both `PF_W`
and `PF_X`, and producing a genuine RWX `PT_LOAD` isn't just a compiler flag.
GNU `ld`'s old `-N`/`--omagic` (merge text+data into one segment) still does
it on a freestanding binary, and `ld` warns when it does.

> ⚠️ **This one snippet is adapted, not re-run.** The original walkthrough's
> inline asm was x86-64 syscall convention (`%rax`/`%rdi`, syscall 60 =
> `exit`). The aarch64 equivalent below — `x8` = 93, argument in `x0`,
> `svc #0` — is written from the arm64 ABI and has **not** been executed on
> this port. Everything else on this page has. Verify the linker warning and
> the `readelf` assertion before trusting the `yara` result.

```bash
cat > /tmp/rwx_start.c <<'EOF'
void _start(void) {
    __asm__ volatile ("mov x8, #93\n mov x0, #0\n svc #0\n");
}
EOF
gcc -nostdlib -static -no-pie -Wl,-N -o /tmp/rwx_test /tmp/rwx_start.c
# expect a linker warning: "... has a LOAD segment with RWX permissions"

# confirm end-to-end rather than trusting the warning. Check the LOAD row
# specifically - a plain `grep RWE` could match a different program
# header (PT_GNU_STACK, say) that also happens to be RWE:
readelf -W -l /tmp/rwx_test |
    awk '$1 == "LOAD" && $7 ~ /W/ && $7 ~ /E/ { found = 1 } END { exit !found }' \
    && echo "confirmed: a LOAD segment is RWX"

# -i isolates Has_RWX_Segment, so these assert on that one rule rather
# than on "some rule in the file matched":
yara -i Has_RWX_Segment rules/elf_analysis.yar /tmp/rwx_test   # expect: match

# negative controls - same rule, real binaries (yara takes one target
# per invocation):
for b in /bin/ls /bin/bash /usr/bin/gcc /usr/bin/python3; do
    yara -i Has_RWX_Segment rules/elf_analysis.yar "$b"
done

# and the same program WITHOUT -Wl,-N, to isolate that the match really
# is about omagic specifically:
gcc -nostdlib -static -no-pie -o /tmp/rwx_control /tmp/rwx_start.c
yara -i Has_RWX_Segment rules/elf_analysis.yar /tmp/rwx_control   # no output
```

## Entropy analysis

The 7.0 threshold was measured, not guessed:

```bash
python3 -c "
import math, collections
def entropy(path):
    data = open(path,'rb').read()
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c/n)*math.log2(c/n) for c in counts.values())
print('ls:', entropy('/bin/ls'))               # ~5.9
"
```

```bash
head -c 100000 /dev/urandom > /tmp/random_sample.bin

yara rules/entropy.yar /tmp/upx_packed        # expect: High_Overall_Entropy
yara rules/entropy.yar /tmp/random_sample.bin # expect: High_Overall_Entropy
yara rules/entropy.yar /bin/ls                # expect: no output
```

Per-section needs a binary that *keeps* its sections but hides high-entropy
content in one — UPX strips them, so `objcopy` simulates it cleanly:

```bash
cp /tmp/ptrace_test /tmp/section_entropy_test
objcopy --add-section .packed_data=/tmp/random_sample.bin \
        --set-section-flags .packed_data=alloc,contents \
        /tmp/section_entropy_test

yara rules/entropy.yar /tmp/section_entropy_test   # expect: High_Entropy_Section
```

The two rules are complementary, not redundant — see
[Detection Rules](Detection-Rules#rulesentropyyar--shannon-entropy).

## Fuzzy hashing

The one layer that does something the others can't: catch a file modified
specifically to break an exact hash.

```bash
sudo pacman -S ssdeep      # or: sudo apt-get install -y ssdeep

# the corpus already holds the fuzzy hash of /tmp/ptrace_test - check
# the seed still matches your build:
ssdeep -b /tmp/ptrace_test

# a "variant": same binary, a few bytes appended. Completely different
# SHA-256, near-identical fuzzy hash.
cp /tmp/ptrace_test /tmp/ptrace_test_variant
echo "extra padding" >> /tmp/ptrace_test_variant

ssdeep -b /tmp/ptrace_test > /tmp/corpus_hash.txt
ssdeep -m /tmp/corpus_hash.txt /tmp/ptrace_test_variant
# expect: a match with a high score (100 in testing)

ssdeep -m /tmp/corpus_hash.txt /bin/ls   # expect: no output
```

**TLSH** — same variant, opposite direction (a *distance*, lower is closer):

```bash
sudo pacman -S tlsh        # or: sudo apt-get install -y tlsh-tools

tlsh -f /tmp/ptrace_test   # check the corpus seed still matches

tlsh -c /tmp/ptrace_test -f /tmp/ptrace_test_variant   # expect diff 5-10
tlsh -c /tmp/ptrace_test -f /bin/ls                    # expect 40+
```

Fuzzy matching only runs on a **YARA miss**, so the round trip needs a file
that doesn't already trigger `heuristics.yar` or `elf_analysis.yar` — the
variant above works, being a normal unpacked binary. One `avd` process reads
both corpora and tries ssdeep first, reaching TLSH only on an ssdeep miss.

Then run each through the live stack with `avd` in another terminal and
confirm the verdict. Thresholds and their calibration:
[Detection Rules](Detection-Rules#fuzzy-hashing-corpus).

## Behavioral heuristics

Rebuild and reload first:

```bash
cd av && make clean && make && cd ..
sudo rmmod av 2>/dev/null; sudo insmod av.ko
dmesg -C
```

**Self-delete** — a bare `cp /bin/true /tmp/x; /tmp/x &` exits too fast to be
useful, so use a script that deletes itself while still running:

```bash
cat > /tmp/selfdel_test.sh << 'EOF'
#!/bin/bash
rm -- "$0"
sleep 2
EOF
chmod +x /tmp/selfdel_test.sh
/tmp/selfdel_test.sh &
sleep 1; dmesg | tail -5
# expect: DETECTED behavioral: self-deleting binary ... - killing
```

**Sensitive path:**

```bash
mkdir -p /tmp/fake_home/.ssh
echo test > /tmp/fake_home/.ssh/id_rsa_test
dmesg | tail -5
# expect: DETECTED behavioral: write-intent open of sensitive path ...
```

**Rapid file modification** — more than `write_open_threshold` (50) *distinct*
paths inside the window:

```bash
mkdir -p /tmp/rapid_test && cd /tmp/rapid_test
for i in $(seq 1 55); do echo "x" > "file_$i.txt"; done
cd - && dmesg | tail -10
# expect: DETECTED behavioral: rapid file modification ... - killing
# the killed process is your shell's `for` loop subshell, so expect the
# loop to terminate abruptly partway through
```

**Rapid extension-append rename** — more than `rename_threshold` (20) renames
matching the encryption shape:

```bash
mkdir -p /tmp/rename_test && cd /tmp/rename_test
for i in $(seq 1 25); do : > "doc_$i.txt"; done
for i in $(seq 1 25); do mv "doc_$i.txt" "doc_$i.txt.crypt"; done
cd - && dmesg | tail -10
```

Read the [four false-positive incidents](Behavioral-Heuristics) before
drawing conclusions from any of these.

## Quarantine and the symlink swap

Trigger any `avd`-driven detection (the EICAR-via-daemon flow, or the UPX
sample):

```bash
/bin/ls -la /var/lib/av-quarantine/
# expect: <pid>_<nanotime>_<original-basename>.quarantined, mode ----------
```

Confirm the original is gone from its old location — quarantine is best
effort and a failure still returns a MALICIOUS verdict, so check for the
`avd: QUARANTINED` line on avd's **stdout** rather than assuming the kill
implies containment
(see [avd Daemon](avd-Daemon#quarantine-is-best-effort--the-verdict-is-not-conditional-on-it)).
Confirm too that the quarantined
copy genuinely can't be read or executed even as root without an explicit
`chmod` back.

**The demonstration worth doing deliberately**: swap `/tmp/eicar.com` for a
symlink to something else immediately after triggering detection but before
`avd` would quarantine it, then confirm the *originally scanned content* is
what ends up quarantined — compare its hash against what `/tmp/eicar.com`
originally held, not whatever the symlink now points at.

Do it both ways, because they exercise different code paths:

| Swap method | Original's link count | What `quarantine_file()` does |
|---|---|---|
| `rename()` | still > 0 | `linkat(AT_EMPTY_PATH)` succeeds |
| `unlink()` + `symlink()` | dropped to 0 | `linkat()` returns `ENOENT`, falls back to copying the fd |

The quarantined content must be correct either way. You should also see the
`possible symlink swap` refusal in `avd`'s output either way, since the final
unlink of the now-swapped path always re-checks identity first. Full
reasoning: [avd Daemon](avd-Daemon#toctou-handling).

## Structured logs

```bash
dmesg | grep 'kernel-av: event='
```

See [Kernel Module](Kernel-Module#structured-logging) for the field grammar.

## Performance benchmark

```bash
sudo tests/benchmark.sh
```

Report both the raw baseline numbers **and** the loaded-vs-unloaded
delta/ratio. Two scenarios measure genuinely different things:

- **`avd` not running** — `av_netlink_scan_request()` returns `-ENOTCONN`
  immediately, no wait at all. This measures only kernel-side hashing +
  signature lookup.
- **`avd` running** — additionally measures the netlink round trip and `avd`'s
  own scan time (YARA, then ssdeep, then TLSH) for every exec that misses the
  kernel-side signature check. This is the realistic end-to-end number and the
  one worth reporting as the real overhead.
