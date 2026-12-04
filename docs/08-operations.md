# 8. Operating SEER

## Updating

```bash
# replace the changed files, then
docker compose up -d --build
```

Migrations run automatically before the API starts.

## Backups

`backup.sh` in the project root backs up the database. Run it from cron and
copy the result off the server. Also keep a copy of your `.env`, in
particular `INTEGRATION_ENCRYPTION_KEY`, in a safe place. Without it stored
credentials cannot be decrypted.

## Health

```bash
docker compose ps
docker compose logs -f api
```

The scheduler's jobs (detection, retention, template refresh,
prioritisation) log in the API output.

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|----------------------|
| Browser warning on first visit | Caddy's own certificate. Use a public name plus `SEER_ACME_EMAIL`, or trust `caddy-root.crt` |
| Agent cannot connect | the server's IP is missing from `SEER_SITE_ADDRESS` |
| Template status says "starter pack" | the server could not reach the internet. Check outbound access, or use **Update templates** and read the message |
| Dependency check "offline" | OSV unreachable; outbound HTTPS needed |
| Scan finds no ports on a host | firewall between SEER and the target; scans start from the SEER server's network position |
| "Engines: Nmap not found" | rebuild the image; or set `SEER_NMAP_PATH` |
| ZAP not used | set `SEER_ZAP_URL`; the target must also have active testing on |
| Everything scanned runs twice a day | each worker runs the scheduler; keep `SEER_API_WORKERS=1` |

## Where scans run from

A scan is performed from wherever SEER is running. A server on your LAN sees
what a LAN attacker would; a cloud server scanning your public site sees what
the internet sees. Run SEER where the view you care about is.

## Contributing

Run the tests before opening a pull request:

```bash
cd backend
pip install -r requirements.txt
pytest tests
cd ../frontend && npm ci && npx tsc -b && npx vite build
```
