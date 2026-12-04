# 5. Response (SOAR)

SEER can act, but it is built to be hard to misuse. The principle: **limited,
reversible, approved, audited.**

## Actions

| Action | Approval | What it does |
|--------|----------|--------------|
| `investigate`, `enrich`, `correlate` | no | gather context for an alert |
| `notify` | no | send a notification |
| `create_incident`, `assign`, `report` | no | organize the work |
| `collect_forensics` | yes | collect approved evidence from an endpoint |
| `block_ip` | yes | block an address through a connected provider (Wazuh, webhook) |
| `agent_block_ip`, `agent_lock_account`, `agent_end_session` | yes | act on a server running the SEER agent, for a limited time |
| `isolate_host`, `disable_account`, `remediate` | yes | stronger containment |

Destructive actions always need a verified approval. Only reversible,
limited actions may be allowed to run automatically, and only if the
organization's policy says so.

## Policies and approvals

**Response policies** decide, per rule and severity, what SEER may do
automatically and what must wait for a human. **Response management** lists
pending approvals and everything that was done.

## Agent safety

The agent can do exactly five things: block an IP, lift a block, lock a user,
unlock a user, end a session. It never runs a shell command. Each command is
signed by SEER, names one server, expires after ten minutes and runs once.
The helper refuses to block the server's own addresses, private networks you
protect, or the SEER server. Blocks and locks end on their own (one hour by
default). Limits: 30 commands per hour and 50 active blocks per server.
`sudo seer-agent responder-reset` removes everything.

## Playbooks

Playbooks run checks and steps in sequence for a kind of alert, so the same
situation is handled the same way every time.

## Audit

Every sign-in, change and action is written to the audit log with who, what
and when.
