# Building and Running

> **All development and testing happens inside a VM.** Kernel modules can and
> will crash your kernel while you learn — snapshot the VM before every test
> run.
>
> ```
> snapshot the VM
> insmod av.ko
> test
> dmesg | tail -50
> rmmod av
> # if it panics/hangs: restore snapshot, fix, repeat
> ```

**arm64 (aarch64) only.** The module hooks `__arm64_sys_execve` by symbol
name and will not build or load on x86_64 — see
[Kernel Module](Kernel-Module#why-arm64-only). Kernel 5.7+.

## Prerequisites (inside the VM)

```bash
sudo apt update
sudo apt install build-essential linux-headers-$(uname -r) git
```

`avd` additionally needs `libnl-genl-3-dev`, `libyara-dev` and `libfuzzy-dev`
(ssdeep). TLSH needs nothing — it is vendored pure C. `av-gui` needs
`python3-gi` and `gir1.2-gtk-4.0`.

## The kernel module

```bash
cd av
make
sudo insmod av.ko
dmesg | tail -20
sudo rmmod av
```

`make CC=clang LLVM=1` builds against a Clang-built kernel — see
[Kernel Module](Kernel-Module#toolchain-support-gcc--clang). Behavioral
thresholds can be set at load time:
[Behavioral Heuristics](Behavioral-Heuristics#load-time-tunables).

There is **no systemd unit for the module.** `insmod` is a deliberate manual
step, which is also why there's nothing for `avd.service` to order against.

For the develop/crash/reload loop, `scripts/av-reload.sh` reloads the module
without losing the signature DB, trust list, protected paths and policy:

```bash
sudo scripts/av-reload.sh                        # uses /etc/kernel-av/state.txt
sudo scripts/av-reload.sh /path/to/other/state.txt
```

## Running `avd` persistently

The [Testing](Testing) walkthroughs run `avd` by hand in a foreground
terminal, which is right for developing against it but not for running it day
to day — it survives neither a logout nor a reboot that way.

```bash
cd userspace/avd
make
sudo make install     # binary       -> /usr/local/bin/avd
                      # unit         -> /usr/lib/systemd/system/avd.service
                      # rules/corpus -> /etc/hyprav/
sudo systemctl daemon-reload
sudo systemctl enable --now avd.service
sudo journalctl -u avd -f   # same output as running it by hand
```

`install` deliberately does **not** enable or start the service. Reviewing
`packaging/avd.service` before enabling something that scans and quarantines
files as root is worth the extra step.

### The unit runs unsandboxed, on purpose

`ProtectSystem=`, `DynamicUser=` and friends would break it, and the unit's own
comments say why: `avd`'s entire job is reading arbitrary files anywhere on the
system and moving malicious ones into quarantine. That is fundamentally
privileged, system-wide work.

`Restart=on-failure` with **no burst limit** is also deliberate. `avd` fails
fast if the module isn't loaded (it can't resolve the `av_genl` netlink
family), so systemd simply retries on a fixed backoff until `insmod` happens —
rather than requiring precise unit ordering against something systemd doesn't
manage.

## Install-path overrides

The usual GNU conventions, and they matter more than usual here because the
unit file is rendered from a template.

```bash
sudo make install PREFIX=/usr DESTDIR=/tmp/pkgroot
```

| Override | Default | Controls |
|---|---|---|
| `PREFIX` | `/usr/local` | where `avd` runs from |
| `SYSCONFDIR` | `/etc/hyprav` | rules and corpora |
| `UNITDIR` | `/usr/lib/systemd/system` | where the rendered unit lands |
| `DESTDIR` | *(none)* | staging root for this one `make install` |

`packaging/avd.service` carries `@BINDIR@`/`@SYSCONFDIR@` placeholders that
`make install` renders, so `ExecStart` in the installed unit always matches
where `avd` actually went:

```
ExecStart=<PREFIX>/bin/avd <SYSCONFDIR>/rules <SYSCONFDIR>/fuzzy_hashes.txt /var/lib/av-quarantine <SYSCONFDIR>/tlsh_hashes.txt
```

**`DESTDIR` is different in kind from the other three.** It is only a staging
root prepended to installed paths for one invocation, so a packaging script
can assemble a tree under `/tmp/pkgroot` before archiving it. It is
deliberately **not** substituted into `ExecStart`: a unit built with
`DESTDIR=/tmp/pkgroot` still points at `<PREFIX>/bin/avd`, the real path once
the staged tree is deployed to `/`.

**`UNITDIR` is not `PREFIX`-derived** either. Some distros expect units under
`/lib/systemd/system` — a packaging convention difference, not a prefix — so a
packager can redirect it without moving `avd` itself:

```bash
sudo make install PREFIX=/usr UNITDIR=/lib/systemd/system DESTDIR=/tmp/pkgroot
```

Runtime tunables (thread counts, timeouts, the fanotify gate) are environment
variables, listed in full in [avd Daemon](avd-Daemon#tunables).

## The rest of the stack

```bash
cd userspace/avctl && make && sudo make install   # binary AND polkit policy
cd ../av-gui       && make && sudo make install
av-gui
```

`avctl`'s polkit policy is required for the GUI's privileged buttons, and it
authorizes only `avctl`'s *installed* path — see
[avctl CLI](avctl-CLI#installing-it) and [av-gui](av-gui).

## Distro packages

Three split packages, same shape across all three distros:

| Package | Contents |
|---|---|
| `hyprav-dkms` | `av.ko` as DKMS source, rebuilt against every installed kernel |
| `hyprav` | `avd` + `avctl` |
| `hyprav-gui` | the GTK4 console |

The module ships as DKMS source rather than a compiled binary because it is
version-pinned to whatever kernel it was built against. All three package
definitions declare **arm64/aarch64 only**.

- `debian/` — `dpkg-buildpackage -us -uc -b`, verified on Debian 13 (trixie)
- `packaging/arch/PKGBUILD` — tracks the git repo; official Arch is x86_64-only,
  so aarch64 is served via Arch Linux ARM using this same format
- `packaging/fedora/hyprav.spec` — `rpmbuild`

CI builds all three on every push. See
[CI and Packaging](CI-and-Packaging) for the build matrix and for the
packaging gotchas each of these files documents in its own header.
