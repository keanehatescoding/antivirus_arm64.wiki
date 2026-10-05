# Architecture: what lives in the kernel vs. userspace

Most of this project is deliberately **not** kernel code. The kernel module's
job is narrow: intercept exec and file events cheaply, do fast checks (hash
lookup, simple counters), and enforce (kill/deny). Anything slow, complex, or
using large libraries — YARA matching, ELF parsing, entropy math, fuzzy
hashing — belongs in a userspace daemon that the kernel module talks to, for
the same reason the early workqueue fix mattered: you don't want blocking,
heavyweight, or crash-prone logic running in kernel context on every process
launch.

```
                    ┌──────────────────────────────┐
   execve/execveat  │  av.ko  (av/)                │
   openat ────────► │  kprobe pre-handlers         │
   unlinkat         │   · SHA-256 + sig lookup     │  fast path, atomic ctx
   renameat(2)      │   · behavioral counters      │
                    │   · enforcement (SIGKILL)    │
                    └──────────┬───────────────────┘
                               │ Generic Netlink
                               │ (AV_C_SCAN_REQUEST / AV_C_VERDICT)
                               ▼
                    ┌──────────────────────────────┐
                    │  avd  (userspace/avd/)       │  slow path, sleepable
                    │   · YARA, weighted scoring   │
                    │   · entropy, ELF analysis    │
                    │   · ssdeep → TLSH fuzzy hash │
                    │   · quarantine (root)        │
                    │   · fanotify exec gate ──────┼──► FAN_OPEN_EXEC_PERM
                    └──────────┬───────────────────┘      (its own exec path)
                               │ Unix socket /run/avd/control.sock
                               ▼
                    ┌──────────────────────────────┐
                    │  avctl  ◄── pkexec ── av-gui │
                    └──────────────────────────────┘
```

Note the module never talks to `avctl` or `av-gui` directly over netlink, and
`av-gui` never touches the module at all — it reads through `avd`'s socket and
writes through `pkexec avctl`. See [avctl CLI](avctl-CLI) and [av-gui](av-gui).

## Two exec paths, not one

Exec decisions can come from either of two independent mechanisms, and this is
the single most important thing to understand about the current design:

| | kprobe path | [fanotify exec gate](Fanotify-Exec-Gate) |
|---|---|---|
| Lives in | `av.ko` | `avd` |
| Sees | a pathname copied with `strncpy_from_user()` | an fd to the file the kernel resolved |
| Enforces by | `SIGKILL` *after* `execve()` committed | `FAN_DENY` *before* the image runs |
| Issue #2's two gaps | **both present** | **both closed by construction** |
| Scope | every exec, always | only marked mounts (gate is on by default, inactive without `AVD_FANOTIFY_MARK`) |

The gate is a **split, not a migration**. The module keeps its kprobes for
everything behavioral — `behavior.c`'s rapid-write window, protected-path
suppression, the `openat`/`unlinkat`/`renameat` hooks — because fanotify has no
equivalent with the same semantics. Only the exec verdict moves.

## Why the module can't just fix issue #2 itself

Both halves of the gap share one cause: the verdict is computed from a
pathname the module copied itself, not from the file object the kernel already
resolved. The correct place to fix that is the `bprm_check_security` LSM hook,
which sees the resolved `struct linux_binprm`.

A module loaded with `insmod` can never register it. `security_add_hooks()` is
`__init` and unexported, so there is no runtime path to becoming an LSM. This
is not a limitation of this project's design; it is a property of the kernel.
Discussion #33 works through the options; the fanotify gate is option C, and it
is the reason the gate exists in `avd` rather than as a better kprobe.

## Scope note on quarantine

Only detections that go through `avd` (YARA, API heuristics, ELF analysis,
entropy, fuzzy hash) get their file quarantined — moved and `chmod 0000`'d
on a best-effort basis: the verdict is emitted either way, so a quarantine
failure kills the process without containing the file.
Kernel-only detections (exact signature match, behavioral heuristics) still
only kill the process.

Doing file rename/unlink from kernel space needs `vfs_rename()`/`vfs_unlink()`,
genuinely risky and version-fragile kernel API territory — the same category
of problem the netlink `genl_family` layout caused earlier in this project.
Userspace `rename()`/`chmod()` carries none of that risk, so quarantine lives
in `avd` instead of `main.c`. See [avd Daemon](avd-Daemon#quarantine) for how
it handles the symlink-swap window.

## Pre-existing kernel taint

`av_init()` checks the kernel's taint state (`test_taint()`) as the very first
thing it does, before setting up anything else, and logs a loud `dmesg` line
(`event=kernel_tainted`) if the kernel was *already* tainted by something else
before `av.ko` loaded.

This does **not** refuse to load — same reasoning as the daemon fail-open
default (see [Netlink Protocol](Netlink-Protocol)): a security module that
won't even start on an imperfect system is worse than one that starts and says
so where an operator can see it. The point is visibility. If something else has
already had the chance to compromise kernel integrity (a prior OOPS, a forced
module unload, a machine check), this module's own detection guarantees don't
mean much, and an analyst reading `dmesg` should know that up front rather
than trusting the results blind.

It deliberately does **not** flag `TAINT_OOT_MODULE` or
`TAINT_UNSIGNED_MODULE`. `av.ko` itself is out-of-tree and (in every workflow
documented here) unsigned, so both get set by this module's *own* load,
unconditionally, on every system. Checking for them would make the warning
fire 100% of the time and mean nothing.

Every other selected flag — `DIE`, `WARN`, `BAD_PAGE`, `CRAP`,
`FORCED_MODULE`, `FORCED_RMMOD`, `MACHINE_CHECK`, `CPU_OUT_OF_SPEC`,
`OVERRIDDEN_ACPI_TABLE`, `SOFTLOCKUP`, `LIVEPATCH`, `AUX`,
`PROPRIETARY_MODULE`, `USER`, `RANDSTRUCT`, `FIRMWARE_WORKAROUND` — is one
this module's own load cannot cause by itself, so seeing any of them means
something else is responsible.

"Selected" deliberately, not exhaustive: `av_taint_flags_of_interest[]` in
`av/main.c` doesn't track every taint flag the kernel defines (the newer
`TAINT_TEST` and `TAINT_FWCTL` aren't checked), only the ones above.

**Verified against a real kernel**: a throwaway helper module calling
`add_taint(TAINT_USER, ...)` correctly produced
`event=kernel_tainted flags="U" reasons="USER"` — and the two always-present
OOT/unsigned flags stayed silent, as designed.

### Why not allowlist kernel *variants* too

Restricting to specific distro kernel builds (`linux-hardened`,
`linux-cachyos`, etc.) is a separate, bigger tradeoff, and it isn't
implemented. `uname -r` string-matching is easy to spoof and doesn't verify
build provenance, and the real fragility this project has already documented —
kprobe symbol names, `genl_family` struct layout — is versioned by upstream
kernel release, not by distro patches. It wouldn't obviously reduce risk
beyond what the [version-pinned CI matrix](CI-and-Packaging) already covers.
