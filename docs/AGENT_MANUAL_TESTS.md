# Local agent: manual test plan

Automated tests cover the agent's protocol, server, CLI integration, the
pure classifiers of every lock trigger, and trigger start-up on Linux and
Windows (Wine). What they cannot cover is the operating system actually
locking the screen, sleeping, switching users or logging off. Run these steps
on each desktop OS before a release, with a real (not test) build.

**Umay has not been independently audited.**

## Setup (all platforms)

```sh
cargo build --release -p umay-cli
export UMAY_STATE_DIR=<a temporary directory>
umay init <tmp>/v.umay
umay add login -t Test -u me -p
umay unlock
umay agent status
```

`umay agent status` must list every trigger. Expected:

| Trigger | Linux (systemd) | macOS | Windows |
|---|---|---|---|
| idle | active | active | active |
| sleep | active | active | active |
| signals | active | active | active |
| screen-lock | active | active | active |
| user-switch | active | unavailable (documented gap) | active |

Before each step below, run `umay unlock` (if needed) and `umay get test`;
it must print the password without asking. After the step, `umay get test`
must ask for the master password (on a terminal) or fail with
`--no-agent`-like prompting, and `umay agent status` must show
`Unlocked: nothing` (or `Agent: not running` where noted).

## Steps

| # | Action | Linux (KDE/GNOME) | macOS | Windows | Expected |
|---|---|---|---|---|---|
| 1 | Lock the screen | Meta+L / Super+L, or `loginctl lock-session` (lockers that do not tell logind, e.g. swaylock or i3lock, are not seen) | Ctrl+Cmd+Q | Win+L | locked |
| 2 | Suspend and resume | `systemctl suspend` | Apple menu → Sleep | Start → Sleep | locked before sleep on Linux (logind delay inhibitor, `systemd-inhibit --list` shows `Umay … delay`) and Windows (waits up to 1 s); always locked on wake |
| 3 | Hibernate and resume (if enabled) | `systemctl hibernate` | — | Start → Hibernate | locked |
| 4 | Switch user | another user via the lock screen | fast user switching | Win+L → other user | locked (macOS: only if the switch locks the screen) |
| 5 | Idle | `umay unlock --idle 1m`, wait 70 s | same | same | locked |
| 6 | Terminate | `kill <agent pid>` | `kill <agent pid>` | Task Manager → End task | `Agent: not running`; socket removed (Unix) |
| 6b | Terminate twice while the shutdown hangs | `kill <pid>; sleep 4; kill <pid>` | same | — | the later signal ends the agent at once (back-to-back signals still shut down cleanly) |
| 7 | Log out and back in | log out (the agent also exits when `$XDG_RUNTIME_DIR` is removed) | log out | sign out | `Agent: not running` |
| 7b | Client without `XDG_RUNTIME_DIR` | `env -u XDG_RUNTIME_DIR umay agent status` while unlocked | — | — | `Agent: running` (found through `<state dir>/run/agent.endpoint`) |
| 8 | Close the terminal that ran `umay unlock` | close it | close it | close it | agent keeps running, still unlocked |
| 8b | Start the agent over SSH (`ssh localhost umay unlock`), then lock the graphical screen | yes | — | — | locked (all graphical sessions of the user are watched) |
| 8c | Windows: `taskkill /PID <agent pid>` (without /F) | — | — | yes | `Agent: not running` |
| 9 | Remote session (Windows only) | — | — | RDP in, disconnect | locked |
| 10 | Another OS user | `sudo -u other umay agent status` with the same `UMAY_STATE_DIR` | same | run as another user | refused: endpoint not owned by this user / not running; `Rejected connections` count rises when they reach the socket |

## Recording

For each OS, record: OS version, desktop, the `umay agent status` output
after setup, and pass/fail per step. A failing step is a release blocker
unless it is listed as a documented gap in `THREAT_MODEL.md` §9.5.
