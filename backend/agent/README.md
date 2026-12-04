# SEER agent

A small program (Go, standard library only) installed on a Linux server. It:

- reads the server's authentication log and any Nginx / Apache access logs,
- sends the lines to SEER with its own device key,
- sends a heartbeat every 30 seconds (the proof that the agent is alive),
- reports the installed software (dpkg or rpm) every 6 hours,
- watches the network (see below).

It never runs commands sent by the server and it never blocks anything yet.
It runs as its own unprivileged user under a hardened systemd unit.

    cd backend/agent
    go vet ./... && go test -race ./...
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o seer-agent .

The Docker build compiles linux/amd64 and linux/arm64 programs and the SEER
server hands them out at `/api/v1/agent/download/<target>` together with
`/api/v1/agent/install.sh`.

## Network watching

Every 10 seconds the agent reads the kernel's own tables (`/proc/net/*`)
and reports facts only; SEER's server decides what is suspicious:

- a **new listening port** (services already running when the agent is
  installed are learned silently, not reported),
- **outbound connections**, once per program and destination every 6 hours
  (connections that never completed are reported as "attempt"),
- a change of the **default gateway's hardware address** (a sign of
  a man-in-the-middle attack on the local network).

Limits: at most 100 observations a minute; anything dropped is counted and
shown in SEER. Command lines are cleaned of passwords and tokens before
they leave the server.

Set `"network_monitoring": false` in the config to switch network watching off.

## Activity and persistence watching

The agent also reports (facts only; SEER's server decides what is suspicious):

- **logins**: who is logged in, from where, and when sessions end (needs the
  system's login records, `/var/run/utmp`; SSH sessions only count when a
  terminal is allocated),
- **accounts**: new or removed users, accounts given root rights (user ID 0),
  accounts that can suddenly log in, changes to administrator groups
  (sudo, wheel, admin, docker, lxd ...) and to the sudo rules,
- **SSH keys**: keys added to or removed from `authorized_keys` files (only the
  fingerprint is sent, never the key),
- **scheduled and startup jobs**: cron, systemd units, `rc.local`, `init.d`,
  `/etc/ld.so.preload`, shell startup files,
- **key configuration files**: SSH server settings, PAM, `/etc/hosts`,
- **web folders** (`/var/www`, `/srv/www`, nginx's default folder, plus
  `watch_web_paths` in the config): new or changed scripts, to catch web shells.

Anything already on the server when the agent is installed is learned as the
starting point and is not reported; only changes after that are. File excerpts
sent to SEER have passwords and tokens removed. Set `"activity_monitoring":
false` to switch this off.

## Full visibility (optional)

Without extra rights the agent can read what any user can read. It cannot see
root's SSH keys, the sudo rules, the cron spool, or other users' programs. SEER
shows this honestly as "partial" coverage in the dashboard. To close the gaps,
install with `SEER_FULL_VISIBILITY=1`. That adds one file,
`/etc/systemd/system/seer-agent.service.d/attribution.conf`, giving the agent
two read-only rights (`CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`). It lets the agent
name the program behind a connection, and see whether it runs from /tmp. Delete
the file and restart the service to go back.

Positions in each log file are saved only after SEER confirms the lines, so
restarts, outages and log rotation lose nothing, and every line carries a
unique ID so SEER never stores a re-sent line twice.

Known limits (version 0.1.0): Linux only; logs must be files (rsyslog writes
them on Ubuntu/Debian/RHEL; journald-only systems need rsyslog installed);
no local blocking yet.

## Automated response (optional)

Install with `SEER_RESPONSE=1` and SEER can act on the server, not only watch it.
It can do exactly five things: block an IP address, lift that block, lock a user
account, unlock it, and end a login session. There is no way to send SEER's agent
a shell command.

### How it is kept safe

- **Two programs, not one.** The normal agent has no special rights; it only
  carries messages. A small second program, `seer-agent responder`, runs as root
  and is the only part that touches the firewall or accounts. It listens on a
  local socket (`/run/seer-responder/responder.sock`) that only root and the
  agent's own user can open.
- **Signed commands.** Every command is signed by SEER. The root helper checks the
  signature itself, so a stolen device key or a taken-over agent cannot forge one.
  A command names one server, expires after ten minutes and runs once.
- **Server-side protection.** The helper refuses to block this server's own
  addresses, its gateway, its DNS server, SEER's address or anything in
  `SEER_PROTECT`. It never locks root or system accounts (user ID below 1000) and
  only unlocks accounts SEER locked itself.
- **Everything ends by itself.** Blocks and locks have a time limit (one hour by
  default, one week at most) and are lifted automatically. After a reboot the
  helper puts back the blocks that should still be active.
- **People stay in charge.** An administrator chooses the mode per server in the
  dashboard: *off* (default), *practice* (shows what would happen, changes
  nothing) or *live*. Someone other than the requester must approve each action
  unless an organization policy allows automatic execution. Limits: 30 commands per
  hour and 50 active blocks per server.

### Install options

| Variable | Meaning |
|---|---|
| `SEER_RESPONSE=1` | Install the root helper and its service. |
| `SEER_PROTECT="203.0.113.0/24, 198.51.100.9"` | Extra addresses and networks that must never be blocked (for example your office). |

### If something goes wrong

`sudo seer-agent responder-reset` removes every block and unlocks every account
SEER locked. It works without contacting SEER. Uninstalling runs it first.

### What was tested for real

Blocking (a connection from the blocked address timed out, then worked again after
undo), locking (account disabled, key login prevented, original expiry restored),
ending a live SSH session, expiry, the kill switch and refusal of protected
targets. Not yet tested: Red Hat family systems and a run under a real systemd.
