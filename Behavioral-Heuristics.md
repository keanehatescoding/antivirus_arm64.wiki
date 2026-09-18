# Behavioral Heuristics (`av/behavior.c`)

Kernel-side, per-PID, mutex-protected behavioral detection. Unlike
[Detection Rules](Detection-Rules), nothing here looks at file *content* — it
watches what a process *does*, from the `openat`/`unlinkat`/`renameat` kprobes.

This is also the part of the project with the most documented false positives.
**Four real incidents are written up below**, each one producing a different
fix. They are the most instructive material in this repo; read them before
trusting any threshold on this page.

## The four heuristics

| Heuristic | Trips on | Default |
|---|---|---|
| **Self-deleting binary** | a process unlinking its own executable | immediate |
| **Sensitive path write/delete** | write-intent open, unlink or rename touching a watched path | immediate |
| **Rapid file modification** | distinct write-intent opens in a trailing window | 50 paths / 2000 ms |
| **Rapid extension-append rename** | distinct renames matching the encryption shape | 20 renames / 2000 ms |

All four enforce by `SIGKILL`, and **none of them can ever kill PID 1** — see
[incident 1](#incident-1-this-heuristic-tried-to-kill-pid-1-on-first-real-vm-test).

### Sensitive paths

Two match modes, deliberately different:

| Pattern | Mode |
|---|---|
| `/etc/passwd`, `/etc/shadow`, `/.ssh/` | bounded substring |
| `/boot/` | **prefix only** |

`/boot/` needs anchoring because as a bare substring it flagged any path
containing a directory literally named `boot` — Quasar-style `src/boot/`
trees, u-boot checkouts. The other three are specific enough that a substring
match rarely fires outside the real path.

The protected-path list (`avctl protect`) is separate and operator-managed;
this list is compiled in.

### Rapid extension-append rename

`is_extension_append_rename()` matches the observable *shape* of an
encryption pass — `document.docx` → `document.docx.crypt` — rather than any
family's specific extension string: new basename is the old basename plus a
non-empty `.something`.

It deliberately does **not** match three very common legitimate patterns a
naive "did the extension change" check would have caught:

- a move preserving the basename (`mv file.txt newdir/file.txt`)
- a rename to an unrelated name (`draft.txt` → `final.txt`)
- atomic write-then-rename finalization (`file.txt.tmp` → `file.txt` — shorter,
  not an addition)

Its threshold (20) is deliberately *lower* than the write-open one (50)
because it counts a much rarer, more specific signal, not "any rename."

## Load-time tunables

Four module params (issue #14), so an operator can tune without rebuilding.
All are validated in `av_behavior_init()` and **reset to the default at load**
if out of range, rather than being clamped silently.

```bash
sudo insmod av/av.ko write_open_threshold=30 write_open_window_ms=5000
```

| Param | Default | Range |
|---|---:|---|
| `write_open_window_ms` | 2000 | 100 – 60000 |
| `write_open_threshold` | 50 | 1 – `MAX_TRACKED_PATHS` (50) |
| `rename_window_ms` | 2000 | 100 – 60000 |
| `rename_threshold` | 20 | 1 – `MAX_TRACKED_RENAMES` (20) |

Both thresholds are capped at their dedup ring's capacity. A higher value
could never trip, so raising past the cap needs a rebuild with a larger ring,
not a new param value — which is why the param is rejected rather than
accepted-and-ignored.

## Memory bounds

`MAX_BEHAVIOR_ENTRIES` caps the live table at 8192. Each entry is a ~5–8 KB
slab dominated by its `PATH_MAX` `exec_path` buffer, and it is reachable by
**any unprivileged process that can `execve()`** — without a cap,
`while true; do /bin/true; done` from any local shell allocates unreclaimable
kernel memory faster than GC can reclaim it. 8192 is ~48 MB worst case,
comfortably above any realistic concurrent-process count while bounding the DoS.

Per-PID state is reclaimed by a periodic sweep (`behavior_gc_fn`, every
`GC_INTERVAL_MS` = 30 s). Liveness is checked with `find_vpid()` +
`pid_task(..., PIDTYPE_TGID)` rather than by hooking process exit directly —
deliberately avoiding the thread-group-teardown-timing fragility this project
has already been bitten by elsewhere (see the `genl_family` history in
[Netlink Protocol](Netlink-Protocol)). 30 s is a starting point, not a tuned
value.

PID reuse is handled by storing the task's `start_time` alongside the entry,
so a genuine reuse (different task, different start time) is distinguishable
from the same still-running process calling `execve()` again.

## Incident 1: this heuristic tried to kill PID 1 on first real-VM test

On first boot with the module loaded, **real system activity — not a
synthetic test** — produced:

```
kernel-av: DETECTED behavioral: rapid file modification (possible ransomware
pattern) "/sys/fs/cgroup/system.slice/systemd-logind.service/pids.max" (pid 1)
- killing
```

**Root cause.** `systemd` (PID 1) routinely writes many cgroup control files
(`pids.max`, `memory.max`) as ordinary service management. The original
threshold (20 opens / 2 s) had no concept of "this is a kernel control-plane
path, not user data," so cgroup writes counted exactly as a ransomware process
encrypting documents in `/home` would. A separate false positive fired on
`/dev/tty1`/`/dev/tty2` for the same underlying reason.

**Two fixes, both necessary:**

1. **Root cause** — paths under `/sys/`, `/proc/` and `/dev/` are now excluded
   from **every** behavior check, the sensitive-path check included. This is
   what stops the false positive happening at all.
2. **Hard safety net, independent of #1** — PID 1 can never be killed by this
   module, under any circumstance, regardless of which heuristic fires or how
   confident it is. This is not a substitute for #1: a heuristic *correctly*
   triggered against a real threat that happened to be running as PID 1
   (implausible, not provably impossible) still shouldn't bring down the whole
   system. Don't rely on any single layer being bug-free when the failure mode
   is "the kernel panics."

The test system apparently kept running afterward, which *suggests* the target
may have been a namespaced PID 1 inside a sandboxed systemd service rather
than true host init — but that was never verified, and neither fix depends on
knowing which case it was. **"We got lucky" and "we fixed it" are two
different, non-substitutable things.**

The threshold was also raised from 20 to 50 as part of this.

## Incident 2: browser storage engine killed as "rapid file modification"

```
kernel-av: DETECTED behavioral: rapid file modification (possible ransomware
pattern) "/home/keane/.zen/<profile>/storage/default/moz-extension+++<uuid>/
.metadata-v2" (pid 87527) - killing
```

**Root cause.** Zen (a Firefox fork)'s storage engine rewrites a handful of
its own small IndexedDB/metadata files repeatedly during completely normal
browsing, easily exceeding 50 write opens in 2 seconds.

Unlike incident 1, this is **not** a path that should be excluded wholesale —
`~/.zen/.../storage/` is user data, and special-casing every browser's profile
directory is pure whack-a-mole. The next legitimate multi-file writer (a
database engine, an IDE's autosave, `git`, a package manager) would trip it
from a different path.

**The fix: count distinct paths, not `openat()` calls.** A dedup ring buffer —
sized to exactly `WRITE_OPEN_THRESHOLD` so it can never overflow before the
threshold itself would fire — tracks path hashes seen in the current window;
repeat opens of an already-seen path no longer increment. A process rewriting
the same few files hundreds of times a second no longer trips this, while a
process touching 50+ *distinct* files still does.

That is a strictly better approximation of "mass file modification" than raw
open count ever was, **independent of the false positive that surfaced it**.

The write-up at the time recorded a caveat: distinct-path counting doesn't help
when the files genuinely *are* distinct, so an archive extraction, a
`git clean`, or a fresh `npm install` could plausibly still trip it. That
caveat is what incident 3 is.

> Also noted then and still true: `openat` is the only open-family syscall
> hooked. `open()` and `creat()` are separate syscalls on some
> architectures/libc versions. Modern glibc routes through `openat` on Linux,
> so this covers the common case; a determined evasion attempt might not.

## Incident 3: cache directories and SQLite journal files

The caveat above predicted exactly what happened next — same heuristic, same
browser, a genuinely different root cause from either fix.

```
kernel-av: event=detected action=kill type=behavioral
path="/home/keane/.cache/zen/<profile>/cache2/entries/8A56562BBBFACFFB…"
reason="rapid file modification (possible ransomware pattern)" pid=1921

kernel-av: event=detected action=kill type=behavioral
path="/home/keane/.zen/<profile>/permissions.sqlite-journal"
reason="rapid file modification (possible ransomware pattern)" pid=120852
```

**Root cause.** Many genuinely *distinct* files — exactly the case dedup
explicitly does not help with. A browser keeps many independent SQLite
databases (permissions, bounce-tracking-protection, places, cookies,
favicons), and every transaction commit creates and deletes a `-journal` or
`-wal` file as a normal SQLite implementation detail. Add `~/.cache/`'s cache2
entries (dozens of small files per page load) and ordinary browsing clears 50
distinct paths in 2 seconds.

**The fix: two narrow exclusions** — same spirit as `/sys`/`/proc`/`/dev`, but
for a structurally different reason. These aren't kernel control-plane
interfaces; their entire *purpose* is disposable, regenerable data that
ransomware has no reason to target.

- **`/.cache/` as a substring**, not a prefix, so it matches
  `/home/<user>/.cache/…` for any user.
- **`-journal` / `-wal` / `-shm` as suffixes** — SQLite's own transient
  transaction files, not user content.

Verified against the exact paths from this incident (all excluded) *and*
against `~/Documents/report.docx`, `~/Downloads/file.exe` and `/etc/passwd`
(all still counted) — the fix does not quietly widen into "ignore anything
under the home directory."

**Critically, these two exclusions gate the volume counters only.** They must
not exempt a path from `path_is_sensitive()`. Folding them into one check let
`mv ~/.cache/staged ~/.ssh/authorized_keys` bypass detection entirely via the
old path's cache match — `~/.cache/staged` is trivially attacker-controlled.
Callers run `path_is_sensitive()` unconditionally.

**Honest gap**: other applications' cache-like directories that don't use the
`.cache` name — some Chromium-based apps use `~/.config/<app>/Cache`, outside
the XDG convention. The same substring pattern extends cleanly; it just hasn't
been needed yet.

## Incident 4: per-origin storage metadata, and stepping back from whack-a-mole

```
kernel-av: event=detected action=kill type=behavioral
path="/home/keane/.zen/<profile>/storage/default/
https+++accounts.youtube.com^userContextId=6/.metadata-v2"
reason="rapid file modification (possible ransomware pattern)" pid=188612
```

Structurally different from all three fixes above: not a repeated file
(deduped), not under `/.cache/`, not `-journal`/`-wal`/`-shm` suffixed. It is
**a new distinct path per website origin visited** — Firefox/Zen creates
`storage/default/<origin>/` per site, each with its own `.metadata-v2`. Browse
enough tabs in a burst and that's 50+ distinct paths again, under yet another
naming convention.

**Why this one did not get its own path exclusion.** Patching this pattern
would almost certainly just delay a fifth: IndexedDB files, Cache API storage,
service worker data, whatever the browser touches next. Four fixes in, chasing
individual naming conventions stopped looking like closing gaps and started
looking like an unwinnable open-ended list. The code had already predicted
this in incident 3's own comment, before it happened.

**The actual fix: exempt the process, not the path.** A runtime-managed
trusted-binary list, keyed by **SHA-256, not path** — a path allowlist is
trivially spoofable by naming malware `zen-bin` and dropping it in the
expected directory; a hash isn't — exempts **the rapid-write counter
specifically** for vouched-for binaries.

Everything else still fully applies to a trusted binary: signature matching,
YARA/heuristics, entropy, fuzzy hashing, the sensitive-path check, self-delete
detection. This suppresses one volume-based signal, for one
cryptographically identified binary, and nothing more.

```bash
sha256sum /opt/zen-browser-bin/zen-bin
avctl trust add <hash> "Zen Browser"
avctl trust list
avctl trust del <hash>
```

**Why this over the alternatives.** Raising the threshold weakens detection
against *every* process, not just browsers — an attacker just stays under
whatever the new number is. A smarter signal (extension diversity,
entropy-of-writes) is a genuinely better long-term answer but a much bigger
lift than this project's scope justified once four real incidents made the
tradeoff concrete. Trusted-process exemption is also the standard real-world
EDR pattern for exactly this problem (publisher/hash allowlisting), not a
workaround invented here.

The trust list is in-memory like the other `/proc` interfaces — persist it
with [`avctl save`/`load`](avctl-CLI#persistence-save--load).

## What none of this claims

`write_open_threshold` and `rename_threshold` are **tunable guesses, not
values derived from real ransomware sample behavior.** The `/sys`/`/proc`/`/dev`
exclusion, the distinct-path dedup, the cache/journal exclusions and the trust
list between them removed four real false positives found in testing. **None
of that claims this heuristic is false-positive-free.** Legitimate tools that
touch many genuinely distinct files fast can still trip it.

Reproductions of each heuristic:
[Testing](Testing#behavioral-heuristics). Adversarial testing against
the volume counters, including the slow-drip bypass:
[Evasion Findings](Evasion-Findings).
