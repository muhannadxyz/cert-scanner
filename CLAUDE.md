# Certificate Risk Scanner

## What this is
A portfolio project for a security/PKI-focused role (Keyfactor). A user types in a domain
(e.g. `keyfactor.com`), and the app pulls real SSL/TLS certificate data from the
[crt.sh](https://crt.sh) Certificate Transparency log API, then shows:

- The domain's primary/current certificate (issuer, issued date, expiry date)
- A risk level (green/yellow/red) based on days remaining until expiration
- A plain-English recommendation based on that risk level
- A subdomain inventory — every unique hostname covered by certs found for the domain

## Tech stack
- **Frontend**: plain HTML, CSS, and vanilla JavaScript — no frameworks, no build step.
  Everything lives in `index.html`.
- **Backend (local dev)**: a minimal Node.js server (`server.js`) using only built-in
  modules (`http`, `https`, `fs`, `path`, `url`) — no npm dependencies.
- **Backend (production/Vercel)**: `api/cert.js`, a Vercel serverless function that
  mirrors `server.js`'s `/api/cert` logic (same retry/fallback behavior) using the
  built-in `fetch`/`AbortController`. Vercel auto-routes `api/cert.js` to `/api/cert`
  and serves `index.html` as a static file at `/`, so no `vercel.json` is needed.
- **Data source**: crt.sh's `?output=json` endpoint
  (`https://crt.sh/?q=<domain>&output=json`).

## Why there's a server at all
crt.sh does not send CORS headers, so a browser fetch directly from `index.html` (whether
served via Live Server or opened as `file://`) gets blocked. `server.js` (local dev) and
`api/cert.js` (Vercel) solve this by proxying `GET /api/cert?domain=<domain>` to crt.sh
server-side and returning the JSON to the browser (same-origin, no CORS issue).

## Resilience: crt.sh fallback to CertSpotter
crt.sh is a free service that frequently times out or returns 5xx under load (sometimes
for extended periods). Both `server.js` and `api/cert.js` handle this with:
1. `fetchFromCrtsh` retries the crt.sh request up to 3 times (15s timeout, 2s backoff)
2. If crt.sh still fails, falls back to **CertSpotter** (SSLMate's free CT log API,
   `https://api.certspotter.com/v1/issuances`, no API key required)
3. `certspotterToCrtshShape` reshapes CertSpotter's `dns_names`/`issuer`/etc. into the
   same field names crt.sh uses (`common_name`, `name_value`, `not_before`, `not_after`,
   `issuer_name`), so the frontend doesn't need to know which source served the data
4. The response includes an `X-Cert-Source: crt.sh` or `X-Cert-Source: certspotter`
   header, which the frontend displays as a small "Data source: ..." label

## How to run
```bash
node server.js
```
Then open `http://localhost:3000` in a browser.

## Deployment
The app is deployed on Vercel. Pushing to the GitHub repo's default branch triggers an
automatic redeploy (Vercel's GitHub integration). To deploy manually: `vercel --prod`.

## Key implementation details
- **Primary cert selection** (`findPrimaryCert`): filters for certs whose `common_name`
  exactly matches the domain (or `www.<domain>`), then picks the most recently issued
  (`not_before`) one. Falls back to the most recent cert overall if no exact match.
- **Subdomain inventory** (`collectSubdomains`): splits each cert's `name_value` field
  (which can contain multiple newline-separated SAN entries), dedupes via a `Set`, filters
  to hostnames ending in the searched domain, and sorts alphabetically.
- **Risk thresholds** (`assessRisk`):
  - `<= 0` days: RED — "EXPIRED"
  - `<= 14` days: RED — "HIGH RISK"
  - `<= 30` days: YELLOW — "MODERATE RISK"
  - `> 30` days: GREEN — "LOW RISK"
- **crt.sh flakiness**: crt.sh is a free public service and frequently returns
  502/404/error pages under load. `server.js` checks crt.sh's actual status code and
  returns a clean `502` JSON error if it's not `200`. The frontend shows a friendly
  "temporarily unavailable, try again" message with a Retry button rather than a raw
  error.

## Known crt.sh response shape
Each entry in the JSON array looks like:
```json
{
  "issuer_ca_id": 247119,
  "issuer_name": "C=US, O=Amazon, CN=Amazon RSA 2048 M04",
  "common_name": "gsnlink.success.keyfactor.com",
  "name_value": "gsnlink.success.keyfactor.com",
  "id": 27037574593,
  "entry_timestamp": "2026-06-10T01:28:01.013",
  "not_before": "2026-06-10T00:00:00",
  "not_after": "2026-12-24T23:59:59",
  "serial_number": "06e942fe7f89c153eeadcb989c6b0bb3",
  "result_count": 2
}
```
A query for a domain like `keyfactor.com` returns ~1000 entries (one row per CT log entry,
lots of duplicates across CAs/logs).

## Status / possible next steps
The core app is working end-to-end (verified against live keyfactor.com data: primary cert
found, risk banner correct, subdomains listed) and is deployed on Vercel. Ideas for further
polish:
- Handle wildcard certs (`*.domain.com`) explicitly in primary cert selection
- Show all certs for the domain (not just the primary), e.g. a timeline/history view
