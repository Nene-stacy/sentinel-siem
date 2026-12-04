# 4. Monitoring (SIEM)

## Getting logs in

The easiest way: **Data Sources → Add device or tool**. Choose what you are
connecting (Linux server, Windows with Sysmon, FortiGate, Nginx, Microsoft
365, Wazuh…). SEER creates a key for that one device, shows step-by-step
instructions with the key and address filled in, confirms when the first logs
arrive, and offers a safe test to prove detection works.

Device keys are scoped: a key works only for its own log type, can be
rotated, and can be revoked without affecting other devices.

### Source types

| Source | Understands |
|--------|-------------|
| `linux_syslog` | `auth.log`, `secure`, syslog: sshd, PAM, sudo, user changes |
| `windows` | Security log (logons, account and group changes, log clearing, new services…) and Sysmon |
| `firewall` | FortiGate, Sophos, iptables/UFW and generic key=value logs; IPS hits become alerts |
| `web_access` | Nginx/Apache logs: login failures, SQL injection, traversal, XSS, command injection, Log4Shell, scanners |
| `email` | mail gateways, Microsoft 365, Google Workspace: phishing, malware, DMARC failures |
| `generic` | SEER's common JSON schema, used by custom apps and the agent |

The full field-level reference is in
[ingestion and response](../backend/docs/ingestion-and-response.md).

### The SEER agent

A small Go program for Linux servers. It ships authentication and web logs,
sends a heartbeat every 30 seconds, reports installed software every 6
hours, and watches the network and the host: new listening ports, outbound
connections, gateway changes (a sign of man-in-the-middle), new accounts,
SSH key changes, cron/systemd persistence, key configuration files, and new
or changed scripts in web folders. It sends facts; SEER's server decides what
is suspicious. Passwords and tokens are stripped before anything leaves the
server. Details: [agent guide](../backend/agent/README.md).

## Detection

Events are checked by detection rules, including brute force, failed-then-
successful login, port scanning, and several single-event signals (IPS hits,
phishing, credential-dumping tools, ARP/DHCP/DNS spoofing, TLS interception,
ransomware behaviour). Rules run when events arrive and on a schedule.

SEER keeps **one open alert per rule and attacker**, so repeated activity
updates one alert instead of creating hundreds.

## Alerts, incidents, investigations

- **Alerts** carry severity, the events behind them, and the AI assistant's
  plain-language explanation if AI is on.
- **Incidents** group alerts that belong to one attack.
- **Investigations** are working notes and evidence collected for an alert.
- **Reports** summarise activity and vulnerability posture for managers.

## Notifications

Email and SMS, filtered by `NOTIFY_MINIMUM_SEVERITY` and rate-limited by
`NOTIFY_MAX_PER_HOUR`. Recipients are managed in the dashboard.

## Retention

Old events are removed on a schedule so the database does not grow without
limit.
