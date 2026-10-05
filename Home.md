# Kernel-Level Linux Antivirus (arm64) — Project Wiki

A Linux kernel-level antivirus built incrementally: from bare LKM basics,
through kprobe-based syscall hooking, to signature-based detection,
YARA/heuristic/entropy/fuzzy-hash scanning, behavioral heuristics, and a
default-on fanotify exec gate that activates once at least one mount is
configured for it. `av/` is the single evolving kernel module —
milestones are marked with git tags, not parallel folders.

The [README](https://github.com/keanehatescoding/antivirus_arm64#readme) is
deliberately just a quick-start. Everything else lives here.

> **All development and testing happens inside a VM.** Kernel modules can and
> will crash your kernel while you learn — snapshot your VM before every test
> run.

## The four components

| Component | Runs as | Talks to | Page |
|---|---|---|---|
| `av/` (`av.ko`) | kernel module | `avd` over Generic Netlink | [Kernel Module](Kernel-Module) |
| `avd` | root daemon | the module, plus its own Unix socket | [avd Daemon](avd-Daemon) |
| `avctl` | CLI, root for writes | `/proc` interfaces + `avd`'s socket | [avctl CLI](avctl-CLI) |
| `av-gui` | unprivileged desktop app | `avd`'s socket + `pkexec avctl` | [av-gui](av-gui) |

Start with [Architecture](Architecture) for why the split falls where it does.

## Where to go

**Understanding the design**
- [Architecture](Architecture) — kernel vs. userspace, the quarantine scope rule, kernel taint checks
- [Kernel Module](Kernel-Module) — the kprobe set, why arm64 only, `/proc` interfaces, persistence
- [avd Daemon](avd-Daemon) — the scan pipeline, quarantine and its TOCTOU handling, every tunable
- [Fanotify Exec Gate](Fanotify-Exec-Gate) — the `FAN_OPEN_EXEC_PERM` path (default-on, activates on `AVD_FANOTIFY_MARK`) that closes issue #2's two exec gaps
- [avctl CLI](avctl-CLI) / [av-gui](av-gui) — the management surfaces

**Detection**
- [Detection Rules](Detection-Rules) — YARA tiers and weighted scoring, the fuzzy-hash corpora, and every manual walkthrough
- [Behavioral Heuristics](Behavioral-Heuristics) — the kernel-side engine and the four real false-positive incidents that shaped it
- [Evasion Findings](Evasion-Findings) — adversarial testing against the engine itself

**Protocols**
- [Netlink Protocol](Netlink-Protocol) — kernel ↔ daemon
- [avd Socket Protocol](avd-Socket-Protocol) — daemon ↔ `avctl`/GUI

**Operating it**
- [Building and Running](Building-and-Running) — install paths, the systemd unit, Flatpak/AppImage
- [Testing](Testing) — the automated suites and step-by-step manual walkthroughs
- [CI and Packaging](CI-and-Packaging) — the five CI tiers and the distro packages

## Honest status

This is a final-year project, and the wiki is written to match: thresholds
that were guessed are labelled as guesses, gaps are documented rather than
glossed, and several pages carry incident write-ups where a heuristic did
the wrong thing on a real machine. Specifically worth knowing up front:

- **arm64 only.** The module hooks `__arm64_sys_*` symbols by name and will
  not build or load on x86_64. See [Kernel Module](Kernel-Module#why-arm64-only).
- **Fail-open by default.** An unreachable or slow `avd` means the exec is
  allowed. `avctl policy set fail-closed` opts out. See [Netlink Protocol](Netlink-Protocol).
- **Issue #2's exec gap is real and only conditionally closed.** The kprobe
  path still computes its verdict from a pathname it copied itself. The
  [fanotify exec gate](Fanotify-Exec-Gate) closes both halves by construction,
  but only on marked mounts — the gate is on by default and activates as soon
  as `AVD_FANOTIFY_MARK=<mountpoint>[:...]` names at least one mount, and an
  install with no mark configured is still in the kprobe-only state.
- **No detection threshold here was tuned against a real malware corpus.**
  Every number (fuzzy-hash scores, entropy cutoffs, the rapid-write window)
  was calibrated against test fixtures and real clean binaries.
- The latest tag is **v0.10.0**; `master` runs well ahead of it and is the
  only supported state. See [SECURITY.md](https://github.com/keanehatescoding/antivirus_arm64/blob/master/SECURITY.md).

The EICAR antivirus test file — a standard, harmless 68-byte string every real
AV vendor uses for exactly this purpose — is used throughout instead of real
malware.
