# av-gui (`userspace/av-gui/`)

A GTK4/Python management console sitting on top of everything else. It is a
normal desktop app, not a daemon — nothing to enable or start, just launch it.

Pages: **dashboard** (`avd` status + counts), **detections** (recent verdict
history), **quarantine** (list/restore/delete), **scan** (on-demand), and
**signatures** / **trust** / **protected** / **policy**. One module per page
under `av_gui/pages/`.

**`av-gui` never touches the kernel module.** It has no netlink code at all.
Every read goes through `avd`'s socket or through `avctl`, and every write goes
through `pkexec avctl`. See [Architecture](Architecture).

## Two unprivileged read paths

| Module | Reads | How |
|---|---|---|
| `av_gui/avd_client.py` | status, detections, quarantine list | `avd`'s control socket directly — see [avd Socket Protocol](avd-Socket-Protocol) |
| `av_gui/procfs_client.py` | signatures, trust, protected, policy | `avctl save -` |

The second one is deliberate reuse: `avctl save`'s replayable line format is
already a parser-friendly dump of all four `/proc` interfaces, so the GUI
consumes that rather than carrying a second parser for the same state. Neither
path needs root.

## One privileged write path

Every add/remove/restore/delete/scan button runs `pkexec avctl …` via
`av_gui/pkexec_helper.py`, gated by the `org.hyprav.avctl.policy` polkit
action. That means **one authentication prompt per action**, rather than a GUI
that runs as root for its whole lifetime.

It is not the only gate, either. `avd` re-checks the caller's uid via
`SO_PEERCRED` on its own privileged verbs regardless of how the request
arrived, so the polkit prompt and the daemon's own check are independent —
see [avd Socket Protocol](avd-Socket-Protocol) and
[avctl CLI](avctl-CLI#the-socket-verbs).

### `pkexec` only authorizes `avctl`'s *installed* path

A polkit action file names one fixed executable
(`org.freedesktop.policykit.exec.path` in
`packaging/org.hyprav.avctl.policy`) and cannot match an arbitrary
build-directory location. Read-only pages work against a plain `./avctl` built
but not installed; **every privileged button needs
`sudo make install` in `userspace/avctl/` first.**

`av_gui/avctl_path.py` resolves the binary for both call sites, and the two
resolutions are deliberately not the same function. The unprivileged reader
(`procfs_client.py`) may take `AVCTL_PATH`; the privileged one
(`pkexec_helper.py`) will not. An attacker-controlled `AVCTL_PATH` on the
privileged path would get *something else* `pkexec`'d with elevated trust, so
that resolver accepts only the exact install locations the policy can
authorize (`/usr/local/bin/avctl`, `/usr/bin/avctl`) and additionally requires
a root-owned, non-group/other-writable executable under root-owned,
non-group/other-writable parent directories. Anything else — a tampered or
missing install included — yields `None`, and the helper surfaces a plain
error instead of elevating anything (issue #97). polkit's own exec.path
cross-check still happens regardless; this just refuses earlier and more
legibly.

### Path input is canonicalized at the GUI boundary

`av_gui/path_validation.py` normalizes and `realpath`s anything typed into the
scan and protect pages, and rejects embedded newline/NUL bytes and paths over
`PATH_MAX`. `avctl` already rejects newlines and `avd` re-validates, so this is
defense in depth plus a better error: the user sees the rejection *before* a
polkit prompt, and what they're shown is what actually gets scanned. It
deliberately does **not** check existence — scan targets must exist but protect
targets may not yet, and an exists-check would only add a TOCTOU between the
check and the `pkexec`'d call. Enforcement stays in `avctl` and the daemon
(issue #97).

## Running it

`avd` must already be running; the GUI only talks to it and to `avctl`.

```bash
cd userspace/avd   && make && sudo make install
sudo systemctl enable --now avd.service
cd ../avctl        && make && sudo make install   # binary AND polkit policy
cd ../av-gui       && make && sudo make install
av-gui   # or find "HyprAV" in your application launcher
```

Overrides: `AVD_SOCK_PATH` (read by `avd`, `avctl` and the GUI) and
`AVCTL_PATH` (the GUI's unprivileged read path only) — the same overrides
`tests/test_avd_socket.sh` uses against a throwaway instance.

`userspace/av-gui/tests/test_av_gui.py` covers the client and helper modules
with no GTK display required.

## Flatpak / AppImage

`packaging/flatpak/` and `packaging/appimage/` package **av-gui only** — not
`av.ko`, not `avd`. Neither a Flatpak sandbox nor an AppImage can contain a
DKMS kernel module or a root daemon talking netlink, so a native install is
required regardless; these are thin GUI clients on top of one, not an
alternative to it.

The Flatpak build is sandboxed and so cannot reach `/run/avd/control.sock` or
exec `avctl`/`pkexec` directly. `av_gui/host_exec.py` routes both through
`flatpak-spawn --host` when it detects it is inside a sandbox
(`/.flatpak-info` present), and is a no-op everywhere else.

> Neither has been build-tested in an environment with
> `flatpak-builder`/`appimagetool` available. **Review the manifests before
> relying on them.** `packaging/flatpak/README.md` and
> `packaging/appimage/README.md` carry the full reasoning, including why the
> AppImage deliberately doesn't bundle GTK4/PyGObject itself.
