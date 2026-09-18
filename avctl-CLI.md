# avctl CLI (`userspace/avctl/`)

One C program, two backends. `avctl` writes to the kernel module's `/proc`
interfaces for everything the module owns, and talks to `avd`'s control socket
for everything the daemon owns. Which backend a verb uses is not arbitrary —
it follows whoever holds the state.

```
avctl add <md5|sha1|sha256> <hex> <name>     ─┐
avctl del <md5|sha1|sha256> <hex>             │
avctl list                                    │
avctl trust add <sha256-hex> <name>           │  /proc, kernel module
avctl trust del <sha256-hex>                  │  (see Kernel Module)
avctl trust list                              │
avctl protect add <absolute-path>             │
avctl protect del <absolute-path>             │
avctl protect list                            │
avctl policy get                              │
avctl policy set <fail-open|fail-closed>     ─┘

avctl save <file|->                          ─┐  both backends: /proc only
avctl load <file>                            ─┘  (see Persistence below)

avctl scan <absolute-path>                   ─┐
avctl quarantine list                         │  avd control socket
avctl quarantine restore <id>                 │  (see avd Socket Protocol)
avctl quarantine delete <id>                 ─┘
```

## The `/proc` verbs

| Verb group | Interface | Holds |
|---|---|---|
| `add` / `del` / `list` | `/proc/kernel_av_signatures` | md5/sha1/sha256 → name |
| `trust …` | `/proc/kernel_av_trusted` | SHA-256 hashes exempt from the rapid-write counter |
| `protect …` | `/proc/kernel_av_protected` | absolute paths whose modification is flagged |
| `policy …` | `/proc/kernel_av_daemon_policy` | `fail-open` (default) or `fail-closed` |

The trust list exists because path-pattern exclusions alone turned out to be
whack-a-mole — see the
[storage-metadata incident](Behavioral-Heuristics#incident-4-per-origin-storage-metadata-and-stepping-back-from-whack-a-mole).
`policy` is documented in full in [Netlink Protocol](Netlink-Protocol).

All four are in-memory kernel state. Writes go in as single lines, and the
input is validated on both sides: `avctl` rejects a newline or an
over-long field before it writes, and the module re-validates rather than
trusting the writer. `protect add` requires an **absolute** path;
`policy set` accepts only the two literal strings.

## Persistence: `save` / `load`

`avctl save <file>` dumps all four interfaces into one file as replayable
write-commands; `avctl load <file>` replays them. An entry that already
exists — the auto-seeded EICAR signature on a fresh load, say — is reported as
*skipped*, not as an error, so a replay onto a freshly-`insmod`'d module is
clean.

```bash
avctl save /etc/kernel-av/state.txt
sudo rmmod av && sudo insmod av/av.ko
avctl load /etc/kernel-av/state.txt
```

`save -` writes to stdout, which is how the GUI reads module state without a
second parser — see [av-gui](av-gui). `save` to a real file is done
atomically: written to a temporary file in the same directory, `fsync`'d,
`rename()`d into place, and the parent directory synced, so an interrupted
save can't leave a truncated state file where a good one used to be.

`scripts/av-reload.sh` wraps the whole save/reload/replay sequence into one
command — see [Kernel Module](Kernel-Module#persistence-avctl-save--avctl-load).

## The socket verbs

`scan`, `quarantine restore` and `quarantine delete` are privileged.
`quarantine list` is not. Authorization is enforced by **`avd`**, not by
`avctl`: the daemon checks the connecting peer's uid with `SO_PEERCRED`, so
running `avctl` as an unprivileged user gets a refusal from the daemon rather
than a local short-circuit. Full command and response grammar:
[avd Socket Protocol](avd-Socket-Protocol).

`AVD_SOCK_PATH` overrides the socket path and is read by `avd`, `avctl` and the
GUI alike, which is what lets `tests/test_avd_socket.sh` run a throwaway
instance against a scratch socket and quarantine directory.

`avctl` sets both a send and a receive timeout on the socket and reports a
timeout distinctly from a connection failure, so a wedged daemon produces
`avctl: timed out waiting for avd response` rather than hanging a terminal (or
a GUI button) forever. `tests/test_avctl_timeouts.sh` covers that path.

## Installing it

```bash
cd userspace/avctl && make && sudo make install
```

`install` places the binary **and** its polkit action file
(`packaging/org.hyprav.avctl.policy`). Both are needed for the GUI's
privileged buttons, because a polkit action file names one fixed executable
path (`org.freedesktop.policykit.exec.path`) and cannot match a
build-directory binary the way the rest of this project's run-it-in-place
workflow allows. A plain `./avctl` built but not installed works fine for
everything read-only.

Same `PREFIX` / `DESTDIR` conventions as the daemon — see
[Building and Running](Building-and-Running).
