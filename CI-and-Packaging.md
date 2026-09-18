# CI and Packaging

Eight workflows in `.github/workflows/`. Four are the build/test tiers, one
updates the kernel matrix, one cuts releases, two are Claude Code
integrations.

Everything module-related runs on **native arm64 runners**
(`ubuntu-24.04-arm`), since the module is arm64-only.

## The kernel version list

`.github/kernel-versions.json` — currently **6.12.110** and **6.18.52** (LTS)
and **7.2.6** (stable). `build-matrix.yml` reads it at run time via
`fromJSON()`.

It's a plain data file rather than inline workflow YAML for a specific
reason: **GitHub refuses to let the default `GITHUB_TOKEN` push a change to
anything under `.github/workflows/`**, even with `contents: write` granted —
that directory needs the separate `workflows` OAuth scope, which only a PAT
carries. The first version of `update-kernel-matrix.yml` edited
`build-matrix.yml` directly and every scheduled run failed. Hand-editing
`versions` works but won't survive the next scheduled run; a one-off extra leg
belongs directly in `build-matrix.yml`.

**`update-kernel-matrix.yml`** runs weekly and re-derives the list from
kernel.org's own EOL flag each run — the two active non-EOL longterm branches
plus current stable — rather than hardcoding it, so it keeps working unchanged
once today's 6.12/6.18 lines retire. Dependabot can't do this (there is no
"kernel.org release" ecosystem, and it has no custom-regex manager for
arbitrary version strings); GitHub Actions themselves *are* a real Dependabot
ecosystem and are handled in `.github/dependabot.yml`.

## Tier 0 — `lint.yml`

shellcheck, cppcheck and yamllint, unconditionally on every push and PR. The
local pre-commit hook runs the same checks but deliberately no-ops when a tool
is missing (to keep commits fast), so without this job unlinted changes could
merge with no backstop (issue #9).

cppcheck scope matches pre-commit exactly: `av/` with
`warning,style,performance`, `userspace/avctl/` with `warning,style`.
**`userspace/avd/` is deliberately not covered** — it currently reports style
findings pre-commit never gated on either, and widening to it is a separate
cleanup.

It also carries one custom check worth knowing about: **`strerror(errno)`
within 10 lines after a `pthread_` call is rejected** (issue #50). The
`pthread_*` family returns its error number and leaves `errno` alone, so
`strerror(errno)` next to one prints whatever unrelated error happened to be
sitting there. The awk implementation strips comments and string literals
first, so an explanatory "use `strerror(rc)`, not `strerror(errno)`" note
doesn't trip it, and it never flags a `strerror(errno)` with no `pthread_`
producer above it.

## Tier 1 — `build-matrix.yml`

Compile-tests `av/` against **gcc and clang** × all three kernel versions —
six legs. This catches API breakage across versions (the
`proc_ops`/`file_operations` split, syscall wrapper argument layout changes),
which is exactly the version-fragility this project has already been bitten by.

**Compile-only.** GitHub-hosted runners can't switch their host kernel, so
this can confirm the module *builds* on each version, never that it works.
That's why runtime testing is a separate workflow.

## Tier 2 — `qemu-boot-test.yml`

Actually boots each kernel version in QEMU and confirms real runtime
detection: `insmod av.ko`, exec a clean file (must **not** be killed), exec an
EICAR file (must be killed, with the structured `event=detected` line present
in `dmesg`).

No busybox, no shell — `tests/qemu-boot/init.c` is a small statically-linked C
program running as PID 1 that loads the module via `init_module(2)` and drives
every check itself. It falls back to **TCG** (software emulation) when
`/dev/kvm` isn't usable, since free-tier runners have inconsistent KVM access;
both paths are exercised and confirmed to behave identically.

**gcc only**, not the full gcc+clang matrix: detection is runtime behavior and
doesn't depend on which compiler built the kernel, so doubling this much
heavier job for that axis isn't worth it. Cross-compiler compatibility is
already Tier 1's job.

It also runs two cases that are about *known gaps* rather than pass/fail:

- **`tests/qemu-boot/cold_launcher.c`** — a minimal binary kept deliberately
  untouched-on-exec, reproducing issue #2's cold-pathname bypass on every run
  instead of letting it go unverified. Its result **doesn't gate the job** —
  either outcome is informative — but it's printed to the serial log. See
  [Kernel Module](Kernel-Module#known-limitation-the-exec-pathname-gap-issue-2).
- **the fanotify gate's fail-closed branch** (issue #51) — a second `avd`
  instance with `AVD_FANOTIFY_FAIL_CLOSED=1` and a low
  `AVD_SCAN_TIMEOUT_SECS` forces an *incomplete* scan at runtime, and the case
  asserts the gate's **tally** rather than a stderr line. See
  [Fanotify Exec Gate](Fanotify-Exec-Gate#testing).

## Tier 3 — `build-packages.yml`

Builds the `.deb` (Debian), `.pkg.tar.zst` (Arch) and `.rpm` (Fedora)
packages on `debian:trixie`, `archlinux:base-devel` and `fedora:latest`
containers respectively, on every push and PR. This catches a packaging
regression — a missing build-dep, a broken Makefile override, a stale pinned
source — the same way Tier 1 catches a kernel-compat regression.

**None of it touches `av.ko`.** `hyprav-dkms` ships the module as DKMS
*source* in all three formats; it compiles later on the end user's machine
against whatever kernel is really installed. This verifies the packages build,
nothing more.

Each packaging file documents a gotcha found the hard way, and they're worth
reading before touching any of them:

- **`debian/control`** — `python3-gi`/`gir1.2-gtk-4.0` are `Build-Depends`,
  not just runtime deps, because `userspace/av-gui/Makefile`'s `install`
  target depends on `checkdeps`, which imports `gi` and loads GTK4. It only
  ever worked on the original test box because those happened to be present.
  `dh_shlibdeps` resolves `libfuzzy-dev` fine despite it shipping no
  pkg-config file, so no manual `Depends:` is needed.
- **`packaging/arch/PKGBUILD`** — `HYPRAV_CI_SOURCE` overrides the git URL,
  because `makepkg`'s git source otherwise always fetches from GitHub
  regardless of what's checked out locally, which would validate the default
  branch instead of the commit under test. CI points it at a `file://` clone
  of the exact commit.
- **`packaging/fedora/hyprav.spec`** — the `gitcommit` macro must be set in a
  **guarded `%if`**, not a bare `%global`: a bare one silently discards
  `rpmbuild --define "gitcommit $SHA"`. Confirmed the hard way, when a real CI
  run kept building one hardcoded commit regardless of `--define`.

  Also: TLSH needs **no** `BuildRequires` at all. Fedora's own `tlsh.spec`
  (f41 → rawhide) only ever built `tlsh-doc` and `python3-tlsh`, never a
  `tlsh-devel`, so `BuildRequires: tlsh-devel` could never have resolved.
  [Vendoring the algorithm](avd-Daemon#why-tlsh-is-vendored-pure-c) is what
  actually fixed that.

## `release.yml`

Triggered by pushing a `vX.Y.Z` tag, or manually against an existing tag ref
for a re-run. It builds **five** formats — the three above plus Flatpak and
AppImage — and publishes them as GitHub Release assets.

The deb/Arch/rpm builds are **not** redefined here; it calls
`build-packages.yml` via `uses:` rather than forking ~200 lines that would
drift out of sync. That workflow's version-stamping steps are gated on
`startsWith(github.ref, 'refs/tags/')` — exactly the condition true here — so
the artifacts carry the real release version instead of the plain-CI
placeholder.

Flatpak and AppImage are deliberately **not** in push/PR CI:
`flatpak-builder` needs a ~1 GB GNOME runtime pull, and neither has been
build-tested in an environment that has the tooling. See
[av-gui](av-gui#flatpak--appimage).

## `claude.yml` / `claude-code-review.yml`

Claude Code integrations: `@claude` mentions in issues, PR comments and
reviews, plus an automatic review pass on opened/updated PRs.
