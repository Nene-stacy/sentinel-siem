# 2. Installing SEER

## Requirements

- A Linux server, or Windows/macOS with Docker Desktop, with Docker and Docker
  Compose v2.
- About 4 GB RAM and 10 GB disk to start.
- Optional: [Ollama](https://ollama.com) for the local AI assistant. SEER
  works without it (`AI_ENABLED=false`).
- To scan things *outside* the machine SEER runs on, the machine must be able
  to reach them. To fetch the daily vulnerability-template update and CVE
  data (OSV, NVD, CISA), it needs outbound internet.

## Steps

1. Get the code.

   ```bash
   git clone https://github.com/Nene-stacy/sentinel-siem.git
   cd sentinel-siem
   ```

2. Create a `.env` file in the project root:

   ```ini
   POSTGRES_DB=seer
   POSTGRES_USER=seer
   POSTGRES_PASSWORD=<a long random password>
   SECRET_KEY=<a long random string>
   INTEGRATION_ENCRYPTION_KEY=<a Fernet key, see below>
   SEER_BIND_IP=<the address SEER should listen on, e.g. 0.0.0.0 or a LAN IP>
   SEER_SITE_ADDRESS=<seer.example.com, or the server's IP>
   ```

   Generate the two secrets:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

   Keep `INTEGRATION_ENCRYPTION_KEY` safe. It encrypts stored credentials;
   if you lose it they cannot be read again.

3. Start everything.

   ```bash
   docker compose up -d --build
   ```

   This starts the database, applies migrations (the `migrate` service),
   starts the API, and starts Caddy, which serves SEER over HTTPS.

4. Open `https://<SEER_SITE_ADDRESS>`.

   - With a public DNS name pointing at the server and `SEER_ACME_EMAIL` set,
     Caddy gets a real Let's Encrypt certificate automatically.
   - Otherwise Caddy issues its own certificate. Browsers warn once; agents
     are given the matching root certificate when they are installed.

5. Create the first administrator. The repository includes
   `backend/create_admin.py` as a starting point for this; check it against
   your organization name before running it:

   ```bash
   docker compose exec api python create_admin.py
   ```

   Then sign in and set up two-step sign-in under Settings.

## Updating an existing install

Replace the changed files, then:

```bash
docker compose up -d --build
```

The `migrate` service applies database changes before the API starts. Your
data lives in the `seer_postgres_data` volume and is not touched by a rebuild.

## Optional components

| Component | How to enable |
|-----------|---------------|
| Local AI | run Ollama; set `OLLAMA_BASE_URL`, `OLLAMA_MODEL`; set `AI_ENABLED=true` |
| OWASP ZAP | run a ZAP daemon; set `SEER_ZAP_URL` and `SEER_ZAP_API_KEY` |
| Live NVD lookups | set `NVD_API_KEY` (free from NIST) |
| Email / SMS alerts | `SMTP_*` / `SMS_*` variables, see [Configuration](03-configuration.md) |

Nmap is already inside the SEER image; nothing to install.
