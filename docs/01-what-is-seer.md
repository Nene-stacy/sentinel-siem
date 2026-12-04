# 1. What SEER is

Most organizations cannot afford a security team. They still face the same
attackers. SEER's goal is to let such an organization handle security
*as though it had a team*: something is always watching, weaknesses are found
and ranked, and every problem comes with plain-language instructions.

SEER is open source so that it can be inspected, trusted and run on your own
infrastructure. Your logs and scan results do not leave your servers.

## The three jobs

**Watch (SIEM).** Logs from servers, firewalls, web servers, email and the
SEER agent flow in. SEER turns them into normalized events, applies detection
rules (brute force, failed-then-successful login, port scans, phishing,
malware signals, ARP/DNS spoofing, and more) and raises alerts. Related
alerts are grouped into one incident, so one attack is one thing to read
rather than fifty.

**Respond (SOAR).** For an alert or incident SEER can investigate, enrich,
correlate, notify people, and, only with the right approval, contain: block an
IP, lock an account, end a session. Every action is limited, reversible and
audited. See [Response](05-response.md).

**Find weaknesses (vulnerability assessment).** SEER scans on its own, with no
dependence on a commercial scanner: networks and hosts, websites, APIs, and
application source code. It finds outdated software, open ports, missing
protections, exposed files, known CVEs and flaws in code, and ranks them by
what matters to *your* organization. See
[Vulnerability assessment](06-vulnerability-assessment.md).

## How the parts fit

```
 servers · firewalls · web · email · SEER agent
                    │  logs
                    ▼
   ingestion ─► events ─► detection ─► alerts ─► incidents
                                          │
                                          ▼
                              response policies ─► approved actions
                                                    (notify · block · lock)

 targets (hosts · sites · APIs · code)
                    │  scans
                    ▼
   engines: network · web · templates · active · code · Nmap · ZAP
                    │
                    ▼
   findings ─► risk ranking ─► reports ─► tracked until fixed
```

The two halves feed each other. A weakness that is *being attacked right now*
(an alert exists for that asset) is ranked above an identical one nobody is
touching.

## Multi-tenancy

One SEER can serve many organizations (for example a managed-service provider
looking after several clients). Every record belongs to an organization, and
the organization always comes from the signed-in user or the device key, never
from data the client sends. One organization cannot see another's data.

## Roles

| Role | Can |
|------|-----|
| `ORG_ADMIN` | everything, including users, device keys, scan targets, code uploads, enabling active testing |
| `ANALYST` | work alerts, incidents, investigations and findings |
| `VIEWER` | read |

## What SEER is not

SEER does not replace a human for every decision, and it does not claim to
find everything. Each finding says how sure SEER is. A clean scan means "SEER
ran its checks and found nothing", not "this system is secure". The
[vulnerability chapter](06-vulnerability-assessment.md#what-a-clean-result-does-and-does-not-mean)
explains the limits honestly.
