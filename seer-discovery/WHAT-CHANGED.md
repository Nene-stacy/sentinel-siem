# seer-discovery  (apply on top of seer-scanner.zip)

Only active.py changes at runtime. NO migration. Rebuild the api:
  Expand-Archive -Path .\seer-discovery.zip -DestinationPath . -Force
  docker compose up -d --build api

## What changed — SEER now finds inputs on its own
The scanner no longer only tests parameters you point it at. Given just a
site's home page it now discovers and tests:

- **URL path ids** — /product/42, /users/alice (REST-style inputs a
  query-string scanner never sees). Only genuine id segments (a number, a hex
  id, or a slug right after a collection like /users/<id>), never route names.
- **Hidden query parameters** — "parameter mining": for a page that exposes no
  parameter, SEER tries a list of common names (id, q, search, category, user,
  file, ...). Each guess is sifted with ONE cheap probe (does it change the
  response, reflect, or error?) and only fully tested if it reacts — so mining
  costs a few requests per guess, never the whole battery, and a wrong guess
  never becomes a finding.
- **Forms and JSON/API bodies** — as before.

## Why your scans kept returning only "plain HTTP"
Every attack technique is run on every input SEER finds — but it only found
inputs in links/forms/the entry URL. Your injectable inputs were reached
another way (path, hidden param, form), so nothing got tested and only the
passive "served over HTTP" finding remained. That is fixed.

## Budget raised so coverage is real
Default active budget is now 3000 requests / 300s / 400 params (was
400/180/120), env-overridable (SEER_ACTIVE_MAX_REQUESTS etc.). Context checks
(stored XSS, SSRF, login, XXE) run before mining so guesses can't starve them.

Verified end to end: given only a home page, SEER finds SQL injection in a
URL path segment AND in a hidden ?q= parameter nothing links to. 88 tests pass.
