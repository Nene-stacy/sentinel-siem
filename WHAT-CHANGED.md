# seer-scanner  (v2 — contains the FIXED Dockerfile; apply only this)

This replaces the previous seer-scanner.zip AND the loose Dockerfile.
Use this one file; discard the other two to avoid confusion.

The only change from the previous seer-scanner.zip is the Dockerfile:
the SSH client (openssh-client, sshpass) now installs in its own step
AFTER the Python packages, so a rebuild reuses your cached Python-install
layer instead of re-downloading every Python dependency from PyPI (which
is what failed on the network timeout).

Apply (includes a DB migration, applied automatically on rebuild):
  Expand-Archive -Path .\seer-scanner.zip -DestinationPath . -Force
  docker compose up -d --build

Everything else is identical to the previous seer-scanner.zip: authenticated
web scanning, credentialed SSH host scanning, out-of-band blind SSRF/XXE,
full SQLi methods, API/JSON testing, exposure reader, CVE/CWE/OWASP refs,
background scans, and the "Vulnerability Assessment" -> "Vulnerability Scanner"
rename.
