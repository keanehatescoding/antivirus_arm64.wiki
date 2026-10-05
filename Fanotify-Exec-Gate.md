# Fanotify Exec Gate

An exec gate in `avd`, built on `FAN_OPEN_EXEC_PERM`. It is discussion #33's
option C, and it closes both of issue #2's exec-time gaps — by construction,
not by narrowing a window.

**On by default. Activates as soon as `AVD_FANOTIFY_MARK=<mountpoint>[:...]`
names at least one mount** — there is deliberately no default mark set, since
marking a mount suspends every exec on it until `avd` answers, so the scope is
the operator's call. An install that never configures a mark is in the same
state it was before the default flipped: `avd` keeps running, the gate stays
inactive, and the kprobe path is the only exec check. `AVD_FANOTIFY_EXEC=0`
turns the gate off entirely.

Landed in `702dd3a` (2026-09-13); flipped default-on in `ada3afd` (2026-10-05).
Lives in `avd.c`'s `fanexec_*` block.

## The problem it solves

Issue #2 tracks two deterministic gaps, both rooted in one thing: the exec
verdict is computed from a pathname the kernel module copied itself, instead of
from the file object the kernel already resolved.

| | What goes wrong |
|---|---|
| **gap 1 — TOCTOU** | `av_work_fn()` re-opens the pathname via `open_exec_target()`, a second and later open than the one `execve()` actually used. Nothing ties the two to the same inode. |
| **gap 2 — cold page** | The kprobe pre-handler runs in atomic context and cannot fault in a userspace page, so `strncpy_from_user()` on a cold pathname returns `-EFAULT` and the handler allows the exec. |

Neither is fixable where it lives. The right hook is `bprm_check_security`,
which sees the resolved binary — but `security_add_hooks()` is `__init` and
unexported, so a module loaded with `insmod` can never register it. See
[Architecture](Architecture#why-the-module-cant-just-fix-issue-2-itself).

## How it closes them

`FAN_OPEN_EXEC_PERM` hands the daemon **an open fd to the exact file the kernel
is about to execute**, with the exec suspended until it answers.

- **gap 1 closes** because nothing is re-opened by path. There is no second
  inode for anyone to swap in. `perform_scan()` already did everything through
  an fd — YARA, SHA-256, fuzzy/TLSH, and quarantine via
  `linkat(AT_EMPTY_PATH)` — so the scan pipeline needed **no change at all** to
  be fed from here instead of from `handle_scan_request()`'s `open(path)`.
- **gap 2 closes** because no pathname is copied out of userspace at all, so
  there is no `-EFAULT` to fail open on.

Two further differences from the netlink path are worth noting:

- **No deadline is imposed from the kernel side.** The netlink path bounds the
  wait with `DAEMON_TIMEOUT_MS`, and expiry means *allow*. A fanotify responder
  runs in ordinary sleepable userspace context with the exec suspended, so it
  can take the time a real scan needs.
- **`FAN_DENY` refuses the exec *before* the image runs**, unlike `av_kill()`'s
  `SIGKILL`, which lands after `execve()` has already committed.

All of this was verified against a real kernel before the implementation was
written, rather than argued from the source — see the spike results in
discussion #33.

## It's a split, not a migration

The module keeps its kprobes for everything behavioral: `behavior.c`'s
rapid-write window, protected-path suppression, and the
`openat`/`unlinkat`/`renameat` hooks. fanotify has no equivalent with the same
semantics. **Only the exec verdict moves here.**

## Enabling it

```bash
sudo AVD_FANOTIFY_MARK=/:/home \
     userspace/avd/avd rules corpus/fuzzy_hashes.txt
```

Setting `AVD_FANOTIFY_MARK` alone is enough — `AVD_FANOTIFY_EXEC` only has to
exist to let an operator opt back out, or to demand the gate come up
(hard-failing if it can't).

| Variable | Default | Meaning |
|---|---|---|
| `AVD_FANOTIFY_EXEC` | *on* (tri-state) | `0`/`false`/`no`/`off` disables; `1`/`true`/`yes`/`on` demands it (hard-fail without marks); unset or unrecognised = default-on |
| `AVD_FANOTIFY_MARK=/:/home` | **none** | `:`-separated mount points to mark. Required to actually activate — there is deliberately no default |
| `AVD_FANOTIFY_FAIL_CLOSED=1` | off (allow) | deny execs the gate could not reach a verdict on |
| `AVD_FANOTIFY_THREADS=4` | 4 | responder threads, 1–32 |

`AVD_FANOTIFY_EXEC` is tri-state rather than a plain bool so a typo in a unit
file falls back to the default (on), not to silently off — the same reasoning
as the strict parsing of the other flags, inverted because this one is on by
default. The other `AVD_FANOTIFY_*` flags above are still the strict plain
booleans described in [avd Daemon](avd-Daemon#environment).

Requires **`CAP_SYS_ADMIN`**, **`CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`**, and
kernel **≥ 5.0** for `FAN_OPEN_EXEC_PERM`. `fanexec_init()` diagnoses each of
those specifically — `EPERM` prints the capability hint, `EINVAL` on
`fanotify_init()` prints the config hint, `EINVAL` on `fanotify_mark()` prints
the kernel-version hint.

On success:

```
avd: fanotify exec gate watching mount "/"
avd: fanotify exec gate watching mount "/home"
avd: fanotify exec gate active (4 responder thread(s), fail-open)
```

> `FAN_CLASS_CONTENT`, not a non-existent `FAN_CLASS_PERM`, despite the name
> suggesting itself: permission events need a content class. `FAN_CLASS_NOTIF`
> can watch execs but can never deny one.

### Why on by default — but still gated on marks

The gate was opt-in through `702dd3a`..`ada3afd` on exactly this reasoning: a
fanotify permission mark **suspends every matching exec** until this daemon
answers, which is a decision about a particular machine rather than a
packaging default. That reasoning still applies to the mark itself — there is
deliberately no default `AVD_FANOTIFY_MARK` and never will be. What flipped is
the extra `AVD_FANOTIFY_EXEC=1` knob that used to sit between an operator
configuring a mark and the gate actually running: setting the one of those
two variables that actually names scope is enough; the second only has to
exist to let an operator explicitly opt back out, or to insist the gate come
up (hard-failing if it can't).

The gate still covers only the mounts named in `AVD_FANOTIFY_MARK`, and the
kprobe path is unchanged and still has both gaps — so an install that never
configures marks is in the same state it was before the default flipped. See
`SECURITY.md`'s "already-known tradeoffs" section for the posture this leaves
the project in.

### How no-marks splits by want

The no-marks branch is where the tri-state actually matters, because an
operator who typed `AVD_FANOTIFY_EXEC=1` wants a hard fail, while an operator
who typed nothing wants `avd` to keep running:

| `AVD_FANOTIFY_EXEC` | `AVD_FANOTIFY_MARK` | behaviour |
|---|---|---|
| `1`/`true`/`yes`/`on` | unset | **hard-fail** — a daemon that was told to gate execs and silently did not is worse than one that fails to come up |
| unset / unrecognised | unset | **soft-off** — one `avd: fanotify exec gate: AVD_FANOTIFY_MARK is unset, gate inactive` line, `avd` continues |
| `0`/`false`/`no`/`off` | any | gate inactive, no log line beyond startup |
| any value other than `0`/off | at least one mount | gate active |

A failed `fanotify_init()`, no mount that could be marked, or no responder
thread that could be started still aborts startup once the gate has gotten
far enough to try.

The *enabled* case is still loud: `fanexec_init()` prints exactly what it
marked and in which mode.

## What fail-closed does and doesn't cover

`AVD_FANOTIFY_FAIL_CLOSED=1` covers every path where the gate did not reach a
verdict:

- **Cannot scan this** — `fstat()` failed, or the file isn't regular.
- **Scanned but didn't finish** — a YARA timeout, a failed rewind, a failed
  hash. `perform_scan()` reports CLEAN for all of these, which is the subtle
  part: CLEAN means "no detection layer convicted", *not* "this file was
  scanned". Without the `result.incomplete` branch, a fail-closed gate would
  allow exactly the execs it was turned on to stop, and an attacker able to
  make a scan time out would have a reliable way to reach one.

It does **not** cover **queue overflow**. On `FAN_Q_OVERFLOW` the event arrives
with `md->fd == FAN_NOFD` and the execs behind those events have *already been
allowed* by the kernel before the daemon hears about them. There is nothing
left to deny:

```
avd: fanotify: EVENT QUEUE OVERFLOW - execs were allowed unchecked
     (raise fs/fanotify/max_queued_events)
```

The default is allow, matching the module's own default and
[the netlink protocol's](Netlink-Protocol) fail-open reasoning.

The shutdown tally makes the split visible — note that an incomplete scan is
counted as *undecided*, not denied, because nothing was actually detected:

```
avd: fanotify exec gate stopped - 1423 allowed, 2 denied, 0 undecided, 0 queue overflow(s)
```

## Operational hazards handled

**Self-deadlock.** A daemon that answers events generated by its own activity
can wedge itself on startup, and the symptom is an unkillable daemon.
`fanexec_handle_event()` self-filters on `md->pid == getpid()` as the very first
thing it does. `FAN_OPEN_EXEC_PERM` only fires on exec and `avd` execs nothing
today, so this guards against a future change rather than an observed hang —
but it's exactly the kind of guard that is impossible to add calmly after the
fact.

**Signals landing on a responder.** `main()` blocks `SIGINT`/`SIGTERM` before
spawning any thread so termination lands on the thread that drives shutdown,
then unblocks them in the main thread before its receive loop — and
`fanexec_init()` runs *after* that point. Since threads inherit their creator's
mask, spawning responders there would hand each one `SIGTERM` unblocked, and
the kernel could run the termination handler on a responder's stack *while it
holds an unanswered permission event*. The responders are therefore spawned
with both signals blocked again.

**Shutdown ordering.** Responder threads are joined **before** the fanotify fd
is closed, because closing it is what releases any still-pending permission
event (as allowed). Closing first would answer an event whose fd a thread still
holds.

**Responders block in `poll()`, not `read()`**, with a 500 ms bound
(`AVD_FANEXEC_POLL_MS`), so a shutdown never waits longer than that for a
responder to notice `shutting_down`.

**An undeliverable verdict terminates `avd`.** If a responder hits an
unrecoverable failure on the shared fanotify fd, it sets `fanexec_aborted` and
raises a signal so the main thread terminates the process. That flag is
deliberately separate from `shutting_down`: the latter is the *scan pipeline's*
drain flag, and a responder setting it directly would retire every scan worker
while the main thread stayed parked in `nl_recvmsgs_default()` with `running`
still 1 — leaving `avd` alive and registered, holding the module's single
daemon slot that `av_nl_register_doit()` refuses to hand to a replacement
(`-EBUSY`, the #10 fix), while answering nothing at all.

A partial write of a `fanotify_response` is retried by re-sending the same
struct: the kernel accepts all of it or none of it.

## Testing

`tests/test_fanotify_exec_gate.sh` has two deliberately separate halves:

1. **Static invariants** on `avd`'s integration. The single property the whole
   redesign rests on — *the exec verdict is computed from the file object the
   kernel resolved, never from a pathname we re-opened ourselves* — is a
   source-level invariant, so it's pinned like one, the same way
   `tests/test_regression_10_14.sh` pins #10/#14. No root, no VM, no module.
2. **Live mechanism checks** (`tests/fanotify_exec_gate.c`), exercising
   `FAN_OPEN_EXEC_PERM` against a real kernel with the same flags and call
   sequence `avd` uses, including a deterministic rename-swap that demonstrates
   gap 1 and its fix side by side. Needs root, self-elevates via `pkexec`.

It runs in `tests/run_all.sh` unconditionally on every host — it is not gated
on `$HOST_ARCH`, because the gate lives in `avd`, which is not arm64-only, and
it skips loudly on a kernel without `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.

The QEMU boot test also exercises the gate end-to-end through `avd` itself,
including the fail-closed branch: a second `avd` instance with
`AVD_FANOTIFY_FAIL_CLOSED=1` and `AVD_SCAN_TIMEOUT_SECS` set low forces an
incomplete scan at runtime (issue #51), and the case asserts the gate *tally*
rather than a stderr line. See [Testing](Testing) and
[CI and Packaging](CI-and-Packaging).

## Security posture

Per [SECURITY.md](https://github.com/keanehatescoding/antivirus_arm64/blob/master/SECURITY.md):
issue #2's gap itself is a known, accepted tradeoff and shouldn't be reported —
but **a way to defeat the gate on a mount it covers is very much in scope**.
