# SEER

**An open-source virtual security operations centre(SOC) for organizations that have no security team.**

SEER watches your systems for attacks, responds safely, and finds
vulnerabilities in your networks, servers, web applications, APIs and source
code, then tells you in plain language what it found and how to fix it. It is
self-hosted, so your logs and scan results stay with you.

> Built so that an organization without a security team can handle security as
> though it had one.
> It's target is small and medium size organizations/companies, Open source org, etc.

## What it does


| **Watch (SIEM)** | Collects logs from Linux and Windows servers, firewalls, web servers, email platforms and the SEER agent. Detects brute force, suspicious logins, port scans, phishing, malware signals and network attacks. Groups related alerts into one incident. |
| **Respond (SOAR)** | Investigates, enriches, notifies, and, with approval, contains: block an IP, lock an account, end a session. Actions are limited, reversible, approved where destructive, and audited. |
| **Find weaknesses** | Scans networks, servers, web apps, APIs and code on its own. No Nessus, Qualys or paid scanner required. |

### Vulnerability assessment

SEER finds problems six ways:

1. **Network and service scan**: open ports, product and version identification (Nmap is built in and run by SEER), known-vulnerable releases, services that allow unauthenticated access.
2. **Web scan**: TLS, exposed files and admin consoles (`.git`, `.env`, phpMyAdmin, Actuator…), secrets, source maps and personal data in pages and scripts, API surface, CORS, software versions. Missing headers are listed separately as hardening advice, not vulnerabilities.
3. **Template engine**: checks for specific known CVEs using the community Nuclei template format, interpreted safely by SEER's own engine and **refreshed every 24 hours**.
4. **Active testing** (opt-in per target): confirms SQL injection (error-based, blind boolean, UNION, and blind time-based across MySQL/PostgreSQL/SQL Server/Oracle), command injection (Unix and Windows), template injection, path traversal, reflected XSS (HTML, attribute and JavaScript contexts), stored XSS, XXE, **blind SSRF and blind XXE confirmed by an out-of-band callback to SEER**, host header injection, unauthenticated record exposure, login weaknesses, open redirects, header injection and stack-trace disclosure, without exploiting them. These run against **API endpoints and JSON bodies** (read from the OpenAPI spec) as well as web pages, and — when you provide a test login — against the **signed-in** surface. Each finding carries its own evidence and fix.
5. **Code scanning**: static analysis of source code (taint analysis for Python; rules for JavaScript/TypeScript, PHP, Java, Kotlin, Ruby, Go, C#), hard-coded secrets, vulnerable dependencies (OSV), and Docker, Compose, nginx, Kubernetes and Terraform misconfigurations.
6. **Other engines**: optional OWASP ZAP integration; import of Nessus, Trivy and ZAP reports.

Findings are ranked by what matters to *your* organization (known exploitation,
internet exposure, asset criticality, live attacks against the asset) and come
with deadlines a small team can meet.

## Quick start

Requires Docker with Compose v2.

```bash
git clone https://github.com/Nene-stacy/sentinel-siem.git
cd sentinel-siem
```

Create `.env` in the project root:

```ini
POSTGRES_DB=seer
POSTGRES_USER=seer
POSTGRES_PASSWORD=<long random password>
SECRET_KEY=<long random string>
INTEGRATION_ENCRYPTION_KEY=<Fernet key>
SEER_BIND_IP=0.0.0.0
SEER_SITE_ADDRESS=<your hostname or the server IP>
```

```bash
# generate the secrets
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# start SEER
docker compose up -d --build
```

Open `https://<SEER_SITE_ADDRESS>`. Full steps, including creating the first
administrator and optional components, are in
[docs/02-install.md](docs/02-install.md).

## Documentation

| Chapter | |
|---|---|
| [What SEER is](docs/01-what-is-seer.md) | overview, roles, multi-tenancy |
| [Installing](docs/02-install.md) | requirements and setup |
| [Configuration](docs/03-configuration.md) | every environment variable |
| [Monitoring](docs/04-monitoring.md) | log sources, agent, detection |
| [Response](docs/05-response.md) | actions, approvals, agent safety |
| [Vulnerability assessment](docs/06-vulnerability-assessment.md) | how scanning works, depth, limits |
| [Security model](docs/07-security-and-safety.md) | what SEER will and will not do |
| [Operating SEER](docs/08-operations.md) | updates, backups, troubleshooting |

## Safety by design

- Every scan target needs an ownership statement; private, loopback and cloud-metadata addresses are refused for web scans.
- Active testing is off by default, enabled per target by an administrator, budgeted, and confirms rather than exploits.
- Vulnerability templates are data, never executed code. Uploaded code is analysed, never run.
- Destructive response actions require approval. Agent commands are signed, single-use and expire in ten minutes. Blocks and locks expire on their own.
- Every record is scoped to an organization; one tenant cannot see another's data.

## Honest limits

A clean scan means SEER's checks found nothing, not that a system is secure.
Network scanning covers common TCP ports, not every port. Active testing covers
thirteen classes, not every bug, and tests as an unauthenticated visitor. Code analysis is deepest for Python. Version
matches can be false positives when vendors back-port fixes. Each finding states
its confidence. SEER is the always-on first line; high-value systems still
deserve periodic professional testing. See
[the vulnerability chapter](docs/06-vulnerability-assessment.md#what-a-clean-result-does-and-does-not-mean).

## Credentialed scanning

Give a target a test login and SEER scans the pages behind it. Give a host SSH
access and SEER reads its installed packages and flags the vulnerable ones — the
ones a port scan cannot see. Credentials are stored encrypted and never shown.

## Roadmap

- Governance, risk and compliance (GRC) module mapping findings to controls
- Git repository connection and SARIF import (Semgrep, CodeQL, Bandit)
- IDOR / authorisation testing across two signed-in users
- MobSF import for mobile apps
- Windows agent

## Development

```bash
cd backend && pip install -r requirements.txt && pytest tests
cd ../frontend && npm ci && npx tsc -b && npx vite build
```

## Security

Please report vulnerabilities in SEER privately to the maintainers rather than
opening a public issue.

## Licence

A licence has not been added yet. Until one is, all rights are reserved. The
maintainers plan to publish SEER under an OSI-approved open-source licence.
