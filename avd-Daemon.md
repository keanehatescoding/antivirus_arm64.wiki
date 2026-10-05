# avd Daemon (`userspace/avd/`)

The root-privileged scanning and quarantine daemon. Everything slow, complex,
or library-dependent lives here rather than in the module — see
[Architecture](Architecture).

| File | Lines | Purpose |
|---|---:|---|
| `avd.c` | ~4400 | netlink client, scan pipeline, quarantine, control socket, fanotify gate |
| `sha256.c` / `.h` | ~260 | self-contained SHA-256 for on-demand scans |
| `tlsh_core.c` / `.h` | ~670 | from-scratch pure-C port of upstream TLSH |
| `tlsh_diff_table.h` | 4630 | `h_distance()` lookup table, extracted by script from upstream |
| `tlsh_shim.c` / `.h` | ~200 | plain-C bridge from `tlsh_core` to `avd.c`'s fd-hashing usage |

## Startup

`avd` loads every `*.yar`/`*.yara` file from the rules directory, plus both
fuzzy-hash corpora, then registers with the kernel module over Generic Netlink
and waits:

```
avd: loaded rules from rules/heuristics.yar
avd: loaded rules from rules/elf_analysis.yar
avd: loaded rules from rules/entropy.yar
avd: quarantine directory: /var/lib/av-quarantine
avd: control socket: /run/avd/control.sock
avd: registered with kernel module (family id N), listening...
```

It fails fast with a clear error if the module isn't loaded yet — it can't
resolve the `av_genl` netlink family. The systemd unit's `Restart=on-failure`
with no burst limit means systemd just keeps retrying on a fixed backoff until
the module shows up, rather than requiring precise unit ordering against
something systemd doesn't manage. See
[Building and Running](Building-and-Running).

## The scan pipeline

For each `AV_C_SCAN_REQUEST`, in order, stopping at the first conviction:

1. **YARA, weighted.** Every loaded rule that matches contributes its
   `weight` metadata to an aggregate score; MALICIOUS needs
   `MALICIOUS_SCORE_THRESHOLD` (100). A rule carrying `override = true`
   convicts on its own regardless of the numeric score. Compound rules are
   scored once, not once per sub-rule — the double-count was issue #14, fixed
   in #26/#37 and pinned by `tests/test_regression_10_14.sh`.
2. **ssdeep fuzzy hash**, only when step 1 did not convict — which includes
   a YARA match that scored *below* the threshold: those deliberately fall
   through here rather than being declared clean, because a weak content
   match plus a corpus hit is still worth convicting on. Similarity score,
   higher is more similar; threshold 60/100.
3. **TLSH fuzzy hash**, only when step 2 did not convict either. `totalDiff()` is a
   **distance** — lower is more similar, 0 is identical;
   `TLSH_MATCH_MAX_DIFF` is 30.
4. **Quarantine** happens at the convicting stage itself, not after all
   three — the first conviction quarantines and returns, so a file caught by
   YARA is never fuzzy-hashed at all. Then reply `AV_C_VERDICT`.

Both thresholds are starting points, not tuned values — see
[Detection Rules](Detection-Rules#a-note-on-every-threshold-here).

Work is handed to a pool of scan worker threads (default 8) through a bounded
queue (default 256) so a slow YARA scan can't stall the netlink receive loop.
A scan that exceeds `AVD_SCAN_TIMEOUT_SECS` (default 10) is abandoned and
reported CLEAN, which is what makes `AVD_FANOTIFY_FAIL_CLOSED` meaningful —
see [Fanotify Exec Gate](Fanotify-Exec-Gate#what-fail-closed-does-and-doesnt-cover).

## Quarantine

On a MALICIOUS verdict the file is moved to the quarantine directory as
`<pid>_<monotonic-nanotime>_<original-basename>.quarantined` and `chmod
0000`'d:

```bash
ls -la /var/lib/av-quarantine/
# expect: ---------- ... 4127_193847000123456_eicar.com.quarantined
```

The pid-plus-nanosecond prefix replaced an earlier `<epoch>_<basename>`:
two files with the same basename quarantined inside the same wall-clock
second collided on that name, and the second one silently clobbered the
first.

Confirm the original is gone from its old location, and that the quarantined
copy genuinely can't be read or executed even as root without an explicit
`chmod` back first.

### Quarantine is best effort — the verdict is not conditional on it

`quarantine_file()` returns `void`, and the MALICIOUS verdict is set *before*
it is called. Every failure inside it is logged to stderr and nothing more:

| Failure | Result |
|---|---|
| quarantine directory unusable | original left in place |
| `linkat()` and the copy fallback both fail | original left in place |
| `unlink()` of the original fails after the copy landed | file exists in **both** places |

The kernel still receives `VERDICT=1` in all three cases and still kills the
exec'ing process, so *detection* doesn't degrade — *containment* does. Nothing
reports the failure back to the kernel, so **a `dmesg` kill line is not by
itself evidence that the file was contained.** That lives only in `avd`'s own
output — and the two halves go to different streams:

| Outcome | Stream | Line |
|---|---|---|
| success | **stdout** (`printf`) | `avd: QUARANTINED "<path>" -> "<dest>"`, plus a trailing `(copy fallback)` when `linkat()` failed and the copy path was used |
| any failure above | **stderr** (`fprintf`) | `avd: quarantine ... failed: ...` |

Under the systemd unit both land in the journal (`journalctl -u avd`); run by
hand in a terminal, the success line is on stdout.

**Buffering caveat.** `avd` never calls `setvbuf()`/`setlinebuf()`, so as soon
as stdout isn't a tty — piped, redirected to a file, or handed to the journal
— glibc block-buffers it while stderr stays unbuffered. A `QUARANTINED` line
can therefore lag the failure lines around it by up to a buffer's worth of
output, and is lost entirely if `avd` is `SIGKILL`ed before that buffer
flushes. **Absence of the line in a journal snapshot is not proof quarantine
failed; presence of a failure line is proof it did.**

### TOCTOU handling

Between scanning a file and quarantining it there's a window where something
with write access to a parent directory could swap the path for a symlink
pointing elsewhere, and `quarantine_file()` would act on the wrong file.

`handle_scan_request()` opens the file **once**, at the very start, before
scanning begins, and every step after that — YARA scan, fuzzy-hash check, and
the eventual quarantine — reads through that same fd rather than re-resolving
the path string. An open fd keeps referring to the exact file it was opened
against for its entire lifetime, regardless of what happens to the path
afterward.

That closes the window for *what content ends up quarantined*.
`quarantine_file()` creates the quarantine copy with
`linkat(fd, "", AT_FDCWD, dest, AT_EMPTY_PATH)`, which links a new directory
entry to `fd`'s underlying inode directly rather than walking the path again,
so it is immune to a same-directory swap regardless of what the swap points at.

> A plain `rename()` through `/proc/self/fd/N` looks like it should do the same
> thing and was tried first. It doesn't: verified empirically, it always fails
> with `EXDEV` on this kernel, because the source is treated as living on
> procfs itself for the cross-device check rather than transparently resolving
> to the real filesystem. `linkat()` + `AT_EMPTY_PATH` is the primitive that
> actually targets the fd's real inode.

`linkat()` can still fail for reasons unrelated to a swap — `EXDEV` if the
quarantine directory is on a different filesystem (hardlinks can't cross
them), or `ENOENT` if the file's link count already hit zero (an
`unlink()`-then-replace race, as opposed to a `rename()`-away one; `linkat()`
can't resurrect a fully unlinked inode even though the fd remains perfectly
valid). Either failure falls back to copying the fd's content directly, which
is just as immune to the swap.

**What is not covered**: removing the *original* from its old location
afterward. `unlink()` has no fd-based equivalent, so that one step has to
re-walk the path, whichever method created the quarantine copy. It gets an
identity re-check (`fstat()` on the fd vs. a fresh `lstat()` on the path)
immediately before it fires and refuses on a mismatch, logging
`possible symlink swap`.

That is risk-reduction, not elimination, for this one narrowed step — but a
failure here now only means the original wasn't also cleaned up from its old
location, never that the wrong content got quarantined. The earlier, wholly
path-based design could get that wrong even with its own re-check, via the
`lstat`/`rename` gap or a same-inode double-swap.

There's a deliberate demonstration of this in
[Testing](Testing#quarantine-and-the-symlink-swap).

## Control socket

`avd` also runs a Unix control socket for `avctl` and the GUI — status, recent
verdict history (last 500), quarantine list/restore/delete, and on-demand
scanning. Full wire format, command list and authorization rules:
[avd Socket Protocol](avd-Socket-Protocol).

Authorization is independent of `pkexec`: `avd` re-checks the caller's uid via
`SO_PEERCRED` on its own privileged verbs regardless of how the request
arrived. Connections are bounded (32 total, 8 per uid, 4 concurrent scans) with
a 5-second receive timeout, so a wedged or trickling client can't occupy the
daemon indefinitely.

## Signal routing

All threads inherit their creator's signal mask. With the mask left unblocked,
a process-directed `SIGTERM` (from `kill(1)`, `systemctl stop`, or Ctrl-C's
`SIGINT`) can run the termination handler on a scan worker or control thread
instead of the main thread. `running` then goes to 0 where nothing observes it
while the main thread stays blocked in `nl_recvmsgs_default()` forever —
shutdown hangs.

The fix blocks both signals before any `pthread_create()`, so workers inherit
them blocked, and unblocks them only in the main thread, so the kernel always
picks the main thread's EINTR-able receive loop for delivery.
`tests/test_avd_sigroute.sh` regression-tests this across 50 rounds, because
with the mask left unblocked delivery is a coin flip per attempt and a single
round would pass by luck roughly half the time.

Related: libnl retries `EINTR` internally, so a signal cannot break
`nl_recvmsgs_default()` out at all. The receive loop therefore polls with a
500 ms bound (`AVD_NL_POLL_MS`) rather than blocking indefinitely — without
that, `SIGTERM` on an otherwise quiet system went unnoticed.

## Tunables

Paths are positional arguments, and each also has an environment override.
Numeric tunables are environment-only, are clamped to the listed range, and
fall back to the default with a warning on stderr if the value doesn't parse.

```
avd [rules_dir] [corpus_file] [quarantine_dir] [tlsh_corpus_file]
```

| Variable | Default | Range | Purpose |
|---|---|---|---|
| `AVD_RULES_DIR` | `rules` | — | YARA rules directory |
| `AVD_CORPUS_FILE` | `corpus/fuzzy_hashes.txt` | — | ssdeep corpus |
| `AVD_TLSH_CORPUS_FILE` | `corpus/tlsh_hashes.txt` | — | TLSH corpus |
| `AVD_QUARANTINE_DIR` | `/var/lib/av-quarantine` | — | quarantine destination |
| `AVD_SOCK_PATH` | `/run/avd/control.sock` | — | control socket (read by `avd`, `avctl` and the GUI) |
| `AVD_SCAN_THREADS` | 8 | 1–256 | scan worker pool size |
| `AVD_SCAN_QUEUE_MAX` | 256 | 1–65536 | bounded scan queue depth |
| `AVD_SCAN_TIMEOUT_SECS` | 10 | 1–10 | per-scan wall-clock budget |
| `AVD_FANOTIFY_EXEC` | *on* | tri-state | the [exec gate](Fanotify-Exec-Gate) — `0`/`false`/`no`/`off` disables; `1`/`true`/`yes`/`on` demands it (hard-fails without a mark); unset or unrecognised = default (on) |
| `AVD_FANOTIFY_MARK` | *(none)* | — | `:`-separated mount points to mark; the gate only activates once at least one is named |
| `AVD_FANOTIFY_FAIL_CLOSED` | off | flag | deny execs the gate couldn't reach a verdict on |
| `AVD_FANOTIFY_THREADS` | 4 | 1–32 | fanotify responder threads |

Boolean flags are deliberately strict about what counts as "on": only `1`,
`true`, `yes`, `on`, case-insensitively. An unset variable, an empty one, and
an unrecognised value all mean off — so a typo in a unit file leaves a
security feature disabled. Because that failure is silent by design, the
*enabled* case is made loud instead: `fanexec_init()` prints exactly what it
marked and in which mode.

`AVD_FANOTIFY_EXEC` is the one exception, and the exception is deliberate.
Its default is *on* rather than off (see
[Fanotify Exec Gate](Fanotify-Exec-Gate)), so an unrecognised value falling
through to "off" would be the silent-disable failure mode this table otherwise
avoids. It is tri-state in `fanexec_parse_want()` instead — unset and
unrecognised both fall back to the default (on), explicit affirmatives still
hard-fail if marks are missing, and only an explicit negative turns it off.

## Why TLSH is vendored pure C

Upstream `trendmicro/tlsh`'s only public API is a C++ class (`Tlsh`) with no
`extern "C"` interface at all — confirmed by reading the actual upstream
header, not assumed from the library's reputation. `avd.c` is plain C, so an
earlier version carried a small C++ shim (`tlsh_shim.cpp`), the one C++
translation unit in an otherwise-C project, purely to bridge to it.

That shim also had to work around real distro drift: Arch/CachyOS's `tlsh`
package installs its header under a subdirectory (`/usr/include/tlsh/tlsh.h`),
Debian/Ubuntu's `libtlsh-dev` installs it flat (`/usr/include/tlsh.h`) — plus a
decade of API and behaviour skew between the two distros' shipped versions
(3.4.4 vs 4.12.0).

Rather than carry that C++-only system dependency and its version-skew
workarounds indefinitely, the algorithm itself is now ported into
`tlsh_core.h`/`tlsh_core.c` — plain C99, no external library, validated
byte-for-byte against the system's real libtlsh across a range of file sizes
before it replaced the shim. This implements only upstream's default compact
digest format (128 buckets, 1-byte checksum, no version prefix), the one every
distro package tested against actually produces; upstream's
`BUCKETS_256`/`CHECKSUM_3B`/version-prefixed variants are out of scope.

`tlsh_shim.h`/`tlsh_shim.c` remain as the bridge between that core and
`avd.c`'s fd-hashing and corpus-comparison usage, but they're plain C now.
This project has no C++ code left, and `userspace/avd/Makefile` builds
entirely with `$(CC)`. Known-answer tests: `tests/test_tlsh_core.sh`.

Similarly, `sha256.c` is self-contained rather than linking libcrypto for one
hash. It's used only for on-demand scans, which have no kernel-precomputed
hash to reuse unlike kernel-triggered ones, and is verified against FIPS 180-4
known-answer vectors in `tests/test_sha256.sh`.
