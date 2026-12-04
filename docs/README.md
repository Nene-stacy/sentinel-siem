# SEER documentation

SEER is an open-source, multi-tenant virtual security operations centre. It
is built for organizations that have no security team: it watches your
systems, finds weaknesses before attackers do, and tells a non-specialist
what to do about them.

| # | Chapter | Read it when you want to |
|---|---------|--------------------------|
| 1 | [What SEER is](01-what-is-seer.md) | understand what it does and how the parts fit |
| 2 | [Installing SEER](02-install.md) | get it running |
| 3 | [Configuration](03-configuration.md) | change a setting or switch a feature on |
| 4 | [Monitoring (SIEM)](04-monitoring.md) | send logs in, understand alerts and incidents |
| 5 | [Response (SOAR)](05-response.md) | let SEER act on an attack safely |
| 6 | [Vulnerability assessment](06-vulnerability-assessment.md) | scan networks, web apps, APIs and code |
| 7 | [Security and safety model](07-security-and-safety.md) | know what SEER will and will not do |
| 8 | [Operating SEER](08-operations.md) | update, back up, troubleshoot |

Two older, more technical notes still apply:
[ingestion and response](../backend/docs/ingestion-and-response.md) and the
[agent guide](../backend/agent/README.md).

## Conventions

- Commands are shown for PowerShell on Windows and for a Linux shell; they
  are marked when they differ.
- "Target" means something SEER is allowed to scan: a website, a host, an
  API, a folder of code.
- "Finding" means one weakness SEER reports, with evidence, impact and a fix.
