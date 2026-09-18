# Kernel Module (`av/`)

The single evolving LKM. Milestones are git tags, not parallel folders.

| File | Lines | Purpose |
|---|---:|---|
| `main.c` | ~2100 | kprobe hooks, workqueue, multi-algorithm hashing, enforcement, taint check |
| `behavior.c` / `.h` | ~1800 | behavioral heuristics — see [Behavioral Heuristics](Behavioral-Heuristics) |
| `netlink_chan.c` / `.h` | ~440 | Generic Netlink channel to `avd` — see [Netlink Protocol](Netlink-Protocol) |
| `netlink_proto.h` | 42 | protocol definitions shared verbatim with `userspace/avd/` |
| `sigtable.c` / `.h` | ~400 | kernel hashtable signature store + `/proc` interface |
| `av_log.h` | 70 | the structured `event=` logging macros |

## The kprobe set

Six kprobes, all registered by symbol name in `av_init()` and unregistered in
reverse order on exit:

| Kprobe | Symbol | Feeds |
|---|---|---|
| `kp_execve` | `__arm64_sys_execve` | signature check, daemon scan, `av_behavior_record_exec()` |
| `kp_execveat` | `__arm64_sys_execveat` | same as above |
| `kp_openat` | `__arm64_sys_openat` | rapid-write counter, sensitive-path check |
| `kp_unlinkat` | `__arm64_sys_unlinkat` | self-delete detection, protected paths |
| `kp_renameat` | `__arm64_sys_renameat` | protected paths |
| `kp_renameat2` | `__arm64_sys_renameat2` | protected paths |

### Why there's no `kp_unlink` or `kp_rename`

Not an oversight, and nothing is lost. Those "old" syscalls were dropped in
favour of the `*at()` forms when the arm64 ABI was designed, and survive on
arm64 only via the compat (32-bit) syscall table, which this module doesn't
hook. glibc's `unlink()`/`rename()` compile down to
`unlinkat(AT_FDCWD, ...)`/`renameat(AT_FDCWD, ..., AT_FDCWD, ...)` on arm64, so
`kp_unlinkat`/`kp_renameat` already see every call site that would have hit
`kp_unlink`/`kp_rename` on x86_64.

### `execveat` was once a complete bypass

`kp_execveat` exists because, before it was added, calling `execveat()`
instead of `execve()` bypassed *every* exec-based check — no hash lookup, no
daemon scan, no `av_behavior_record_exec()` call at all. glibc ships no
`execveat()` wrapper, so reaching it means `syscall(SYS_execveat, ...)`
directly, but that is a trivial thing for an attacker to do.
`tests/evasion/test_execveat_bypass.sh` now covers six variants of it,
including `memfd_create()` + `AT_EMPTY_PATH` fileless exec. See
[Testing](Testing#evasion-tests).

## Why arm64 only

The module hooks the syscall entry point **by symbol name**, and that name is
architecture-specific. On arm64 kernels 5.7+ the wrapper is
`__arm64_sys_execve`; arguments live inside an inner `struct pt_regs`, not
directly in the outer one, because of the syscall wrapper macro.
`HOOKED_SYSCALL_NAME` in `av/main.c` pins that name.

```bash
sudo grep sys_execve /proc/kallsyms
```

On x86_64 the symbol would be `__x64_sys_execve` and the register layout
differs (notably x86_64's `r10`-for-`rcx` substitution, which arm64 has no
equivalent of — see the comment near `main.c:1765`). Porting back would mean
more than a string change, which is why the module refuses to pretend: it
targets arm64 and will not build or load elsewhere. `master` was ported from
x86_64 to arm64 in `55d7b26` (tag `v0.10.0`).

## `/proc` interfaces

Four, all in-memory kernel state with no persistence of their own:

| Path | Managed by | Holds |
|---|---|---|
| `/proc/kernel_av_signatures` | `avctl add`/`del`/`list` | md5/sha1/sha256 → name |
| `/proc/kernel_av_trusted` | `avctl trust …` | SHA-256 hashes exempt from the rapid-write counter |
| `/proc/kernel_av_protected` | `avctl protect …` | absolute paths whose modification is flagged |
| `/proc/kernel_av_daemon_policy` | `avctl policy get`/`set` | `fail-open` (default) or `fail-closed` |

Read modes are deliberately not world-readable — the trusted and protected
lists are indicators-of-compromise lists, and leaking them tells an attacker
exactly what will and won't be noticed. `tests/test_regression_10_14.sh` pins
the modes at the source level, since issue #32 noted no test covered them.

## Persistence: `avctl save` / `avctl load`

Everything in those four interfaces vanishes on `rmmod`. The module only ever
auto-seeds the one EICAR test signature at `insmod` time, and
`/proc/kernel_av_daemon_policy` always comes back up as `fail-open` regardless
of what it was set to before.

`avctl save <file>` dumps all four into a single file as replayable
write-commands; `avctl load <file>` replays them. An entry that already exists
(the auto-seeded EICAR signature on a fresh load, say) is reported as skipped
rather than as an error.

```bash
./userspace/avctl/avctl save /etc/kernel-av/state.txt
sudo rmmod av && sudo insmod av/av.ko
./userspace/avctl/avctl load /etc/kernel-av/state.txt
```

`scripts/av-reload.sh` wraps exactly that sequence into one command, for the
panic/fix/reload loop this project's manual `insmod`/`rmmod` workflow implies
day to day. It saves (skipped if the module isn't currently loaded), reloads,
then replays (skipped if no state file exists yet — the very first run):

```bash
sudo scripts/av-reload.sh                        # uses /etc/kernel-av/state.txt
sudo scripts/av-reload.sh /path/to/other/state.txt
```

It aborts before `rmmod` if the save step fails, so a write error (disk full,
permissions) never silently drops the current state. There is still no
*automatic* persistence across a bare `rmmod` or a crash outside this script —
all four interfaces genuinely are in-memory only.

## Enforcement and the PID 1 floor

Kernel-side detections enforce with `SIGKILL` via `av_kill()`. Two properties
worth knowing:

1. **PID 1 can never be killed by this module**, under any circumstance,
   regardless of which heuristic fires or how confident it is. This is a hard
   safety net independent of any path exclusion — see the
   [PID 1 incident](Behavioral-Heuristics#incident-1-this-heuristic-tried-to-kill-pid-1-on-first-real-vm-test).
2. **`SIGKILL` lands after `execve()` has already committed.** The image is
   running by the time the signal is delivered. That is inherent to enforcing
   from a kprobe and is precisely what `FAN_DENY` in the
   [fanotify exec gate](Fanotify-Exec-Gate) does not have to settle for.

## Structured logging

Every detection/clean/suppressed event is a single grep/awk-parseable line:

```bash
dmesg | grep 'kernel-av: event='
# event=detected action=kill type=signature path="..." reason="..." pid=N
# event=clean type=daemon path="..." pid=N md5=... sha1=... sha256=...
# event=suppressed action=none type=behavioral path="..." reason="..." pid=1
# event=kernel_tainted flags="U" reasons="USER"
```

`type=` distinguishes which layer decided: `signature`, `daemon`,
`behavioral`, `fail-open`, `fail-closed`.

## Toolchain support (GCC / Clang)

A kernel module generally must be built with the same compiler family as the
target kernel — this matters against a Clang-built kernel (CachyOS's `-clang`
variant, say), especially under LTO/CFI configs. Rather than maintaining
separate branches, the Makefiles take `CC`/`LLVM` overrides passed straight
through to the kernel build system:

```bash
make                    # default: GCC
make CC=clang LLVM=1    # build against a Clang-built kernel
```

CI builds both toolchains against all three kernel versions — six matrix legs.
See [CI and Packaging](CI-and-Packaging).

## Known limitation: the exec pathname gap (issue #2)

`handler_pre()` copies the exec'd pathname with `strncpy_from_user()` and
`av_work_fn()` re-opens that name later. Both halves are evadable:

- **Cold pathname page.** The pre-handler runs in atomic context and cannot
  sleep to fault a page in, so a genuinely non-resident pathname page returns
  `-EFAULT` and the handler allows the exec without scanning anything.
- **TOCTOU on the re-open.** `open_exec_target()` is a second, later open of
  the same name. Nothing ties it to the inode the kernel resolved.

Three fixes were considered and rejected in `handler_pre()`'s own comment
(deferring the copy to workqueue context, failing closed on `-EFAULT`, and
switching to an LSM hook — the last being impossible for a module, see
[Architecture](Architecture#why-the-module-cant-just-fix-issue-2-itself)).
`tests/qemu-boot/cold_launcher.c` reproduces the cold-page half on every CI
run. The [fanotify exec gate](Fanotify-Exec-Gate) closes both halves where it
is enabled; the kprobe path is unchanged and still has both.

Full adversarial write-up: [Evasion Findings](Evasion-Findings) finding #5.
