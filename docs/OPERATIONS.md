# Operations and API guide

## Configuration

Use scripts/configure.py to create a private .env file from .env.example. The script leaves an existing file intact. In deployments, inject values from a secret manager. Restart processes after changes. Use hex for DB_PASSWORD because the Compose connection URL interpolates it directly.

| Variable | Purpose |
| --- | --- |
| DEMO | 1 enables synthetic providers, sample records, account shortcuts, simulated mail and visible reset codes. Set explicitly to 0 on a fresh non-demo installation |
| PREVIEW | 1 enables first-visit admin sign-in when DEMO is also 1. Leave 0 outside isolated previews |
| APP_SECRET | At least 32 random characters, stable across processes and restarts. Signs access tokens and derives the key for stored authenticator secrets |
| DB_PASSWORD | Password for the Compose PostgreSQL database role |
| ADMIN_EMAIL, ADMIN_PASSWORD | Initial administrator for a fresh non-demo database. Minimum 12-character password. Change it on first sign-in |
| SECURE_COOKIES | Use 1 behind HTTPS. Use 0 only for local plain HTTP evaluation |
| DEBUG | Leave at 0. Development-only exception propagation with 1 |
| WEB_PORT | Compose loopback port, default 3000 |
| DATABASE_URL | SQLAlchemy URL, e.g. sqlite:///utias.db. Compose sets its own PostgreSQL URL |
| REDIS_URL | Optional Redis URL for request limits. Set by Compose |
| EMBED_WORKERS | 1 for local threads. Compose forces 0 and starts separate processes |
| SMTP_HOST, SMTP_USER, SMTP_PASSWORD, MAIL_FROM | Optional email delivery, implicit TLS port 465. Configure before using non-demo reset or email |
| FEED_ALIAS, TOKEN_ALIAS | Replace ALIAS with a restricted uppercase identifier. Set a fixed HTTPS feed URL and optional bearer token |
| PUBLIC_ORIGIN | Exact external HTTPS origin. Cross-origin browser writes are rejected when configured |
| LAST_BACKUP | Operator-supplied backup timestamp shown on System Health |
| SEED_COUNT | Number of seed candidates, defaults to 2846. Leave at the default for the full dataset |

## Database lifecycle

The versioned migration entrypoint is backend/db.py. It creates schema_versions, applies schema versions 1 and 2 inside a transaction and creates indexes. PostgreSQL takes an advisory transaction lock for bootstrap. The seed command does nothing if an organization exists. Use a fresh database to get the latest demo fixture. Keep demo and non-demo storage completely separate. A running installation never needs a destructive reset for an ordinary restart.

```sh
.venv/bin/python -m backend.db
.venv/bin/python -m backend.seed
docker compose exec -T backend python -m backend.db
```

Use the commands that match your runtime. To deploy to staging, provision a separate private host and database. Configure credentials and real mail, remove demo access, put the loopback web port behind a TLS gateway and restrict ingress to the organization. Match the gateway upload limit to the app. Forward the event stream without buffering. Set secure cookies. Run the health checks, sign in, rotate the temporary password, set up an authenticator, configure one test source and perform a job and report smoke test before enabling schedules.

## API conventions

A browser session uses HTTP-only cookies. For automation, create a named key in Administration, copy it once, store it in a secret manager and send it as a Bearer token over HTTPS. Keys expire after 90 days and inherit the issuing user's permissions. Administration of identity, keys and settings requires an interactive sign-in. Issue keys sparingly.

Write requests use JSON. Times are Unix seconds unless a date input is indicated. Report date ranges include both selected UTC dates. Collection reads accept page, limit from 1 to 500, q, status, severity, type, sort and order. They return total and items. IDs are UUID strings. Validation and authorization failures use HTTP status codes with a detail field. A 401 may require session refresh. A 403 indicates a permission or request-origin problem. A 409 indicates a duplicate or an invalid reference. A 422 indicates validation failure and a 429 indicates rate limiting.

The live /docs and /openapi.json list concrete methods and paths. These are example payloads for the principal calls. Substitute UUIDs from the responses. The UI and API accept a single normalized IOC value per record.

| Method and path | Example body or result |
| --- | --- |
| POST /api/auth/login | `{"email":"analyst@utias.local","password":"ChangeMe123!","remember":false}` |
| POST /api/auth/verify-2fa | `{"challenge":"returned challenge","code":"authenticator code"}` |
| GET /api/auth/me | Account, role, permissions and organization settings |
| POST /api/auth/refresh or /api/auth/logout | `{}` |
| POST /api/auth/forgot-password | `{"email":"analyst@utias.local"}` |
| POST /api/auth/reset-password | `{"token":"reset code","password":"new password"}` |
| GET /api/iocs?q=192.0.2.42 | Filtered indicator list |
| POST /api/iocs | `{"value":"sample.example","confidence":90,"tags":["training"]}` |
| POST /api/iocs/bulk-import | `{"items":[{"value":"sample.example"}]}` |
| POST /api/iocs/bulk-update | `{"ids":["uuid"],"action":"tags","tags":["review"]}` |
| POST /api/iocs/{id}/enrich | `{}` uses enabled passive providers and feed context, or demo data |
| POST /api/iocs/{id}/verdict | `{"verdict":"Suspicious"}` |
| POST /api/alerts | `{"name":"Review signal","ioc":"uuid","asset":"LAB-01"}` |
| PATCH /api/alerts/{id} | `{"owner":"Jordan Lee","status":"In Review"}` |
| POST /api/alerts/{id}/escalate | `{"name":"Review incident","owner":"Jordan Lee"}` |
| POST /api/incidents/{id}/timeline | `{"body":"Validated against training logs"}` |
| POST /api/incidents/{id}/evidence | `{"body":"Reference LAB-EV-3"}` |
| POST /api/data-sources | `{"name":"Training source","type":"Demo","poll":1440}` |
| POST /api/data-sources/{id}/sync | `{}` returns a queued job. Inspect GET /api/jobs/{id} |
| POST /api/detections | `{"source":"DNS","events":[{"value":"sample.example","asset":"LAB-01"}]}` |
| POST /api/reports | `{"type":"Incident report","target":"uuid","name":"Investigation"}` |
| GET /api/reports/{id}/download?format=pdf | Binary PDF. JSON and CSV also supported |
| GET /api/events | Session-based server-sent notification updates |
| GET /api/dashboard/summary | IOC totals, 24-hour count, critical alerts, open incidents, mean risk and matches |

## Passive integrations

Admin → Connections → Check public feeds downloads published lists and returns their size and retrieval time. Each process caches the lists for 15 minutes. This action is available in the demo. Demo ingestion remains synthetic. A live installation with PUBLIC_REPUTATION=1 compares IPs against Feodo Tracker and Emerging Threats, and domains or URL hosts against Phishing Army. There is no direct connection to an indicator. A missing listing means unknown. A feed may be unavailable or empty.

To import a public IP list on a live instance, select Add source next to Feodo Tracker or Emerging Threats. Keep the uppercase alias FEODO or EMERGING, choose a polling interval of at least 15 minutes, save, test and sync. Open the resulting job. Phishing Army is used for comparisons only. Check publisher terms before use.

Optional vendor queries require ALLOW_VENDOR_LOOKUPS=1 plus VT_API_KEY for VirusTotal, ABUSEIPDB_KEY for AbuseIPDB or ABUSECH_KEY for MalwareBazaar and URLhaus. Full URL queries require ALLOW_URL_LOOKUPS=1 as well. Apply organizational approval before enabling either switch. Never include a secret in an indicator. Use Re-enrich IOC or select up to 25 indicators and choose Queue enrichment. The indicator page shows provider history, timestamps, listed status and score factors. Check the status when a provider times out or a key has no quota.

For a real feed, set FEED_TEAM_FEED to a reviewed HTTPS export URL on the server. If needed, set TOKEN_TEAM_FEED to its bearer credential. Restart the API and worker. In Data Sources, enter TEAM_FEED as the alias. Use Test connection and then Sync now. Raw endpoints and tokens stay on the server. Every permitted destination must be trusted, subject to restricted egress, and return the expected schema. Keep credentials out of URLs.

The parser handles CSV headers and JSON lists or common objects, Attribute, data, urls, indicators, results and response envelopes. It accepts value, name, ioc, url, sha256_hash, ip, domain or observable_value, and extracts a simple single-quoted equality value from an indicator pattern. Prefer canonical value, confidence, reputation, tags and optional context. Feed rows can supply country, city, ASN, network organization, ISP, hosting, DNS, TLS, WHOIS, HTTP, redirects, malware, actor, campaign and reference fields using lower-case keys. The client does not fetch, resolve, render or execute indicator contents. Results in demo mode are simulated. Live enrichment combines available context and passive provider results.

Choose the protocol matching the approved endpoint. MISP uses the attribute REST search endpoint with a 2,000-item request limit. STIX/TAXII uses a TAXII 2.1 collection objects endpoint with up to 20 pages of 500 items. OpenCTI uses the GraphQL endpoint and up to 20 pages of 250 indicators. Restrict the upstream export to a supported window and validate schemas and provider terms. URLhaus, Abuse.ch and MalwareBazaar export modes use the configured Auth-Key header. Generic CSV and JSON exports support bearer credentials. A custom provider token never goes to the browser.

File imports use CSV with headers or a JSON array. Maximum 2,000 indicators or 5,000 telemetry rows per request, also subject to configured byte limits. Uploads are parsed by the browser. The server validates normalized fields. Use an approved structured export for DNS, firewall, proxy, endpoint, web access, email or authentication logs. Map the candidate value column and optional asset, event and timestamp fields. Preprocess raw multiline logs in the authorized source system.

## Authorized continuous telemetry

Create training.example in IOC Intelligence. As an administrator, open Connections and issue a collector token. Store it as UTIAS_COLLECTOR_TOKEN in the collector process environment through your secret manager. The token permits batch submission and status checks under the issuing account. Record IDs and counts are returned. Use one checkpoint per file and source. Run the following from a local checkout with requirements installed.

```sh
export UTIAS_URL=http://127.0.0.1:3000
.venv/bin/python scripts/collector.py examples/events.ndjson --source training --checkpoint training.offset --once
```

For continuous use, specify an approved NDJSON export, use HTTPS and omit --once. Each complete line must contain at least one supported value such as domain, dns_query, ip, destination_ip, hash, url or sender. The collector forwards allowlisted fields, reads 100 lines at a time and advances the checkpoint after server acceptance. Malformed lines require correction. Monitor Ingestion Jobs for asynchronous failures, including after acceptance. The server encrypts pending payloads, removes them after success and preserves the idempotency record. Failed jobs retain encrypted payloads for retry. No network capture is performed.

Direct clients POST /api/telemetry/batches with a collector Bearer token, source, stable batch_id and 1–1,000 events. GET /api/telemetry/batches/{job_id} reports progress. Reusing a batch ID within a source and account returns the original job. Change the key for changed data. Use Connections to revoke a token.

## Job and notification operations

An enabled feed is polled in minutes. The scheduler checks roughly every 15 seconds. Run now creates a queued job. The worker claims a job, records progress, imports records transactionally, updates source health and records counts. Errors trigger increasing delays and eventually Failed with a dead-letter flag. Retry a failed job after correcting the source. Queued jobs can be cancelled. Running jobs older than 15 minutes are eligible for recovery, so configure upstream timeouts accordingly. Archived IOCs older than the configured retention period are soft-deleted during daily housekeeping. Review snapshots and audit retention separately.

Report schedules repeat at a fixed day interval and reuse the original filters. Leave dates empty to include all records at each run. Immediate downloads support PDF, JSON and CSV. PDF sections control the rendering, while machine-readable downloads retain complete records. Delivery is restricted to the user's account address. In demo mode email delivery produces a local notification. The notification bell is refreshed through server-sent events. If a connection is interrupted the browser reconnects and polling continues.

Configure SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, UTIAS_WEBHOOK_URL or ALERT_EMAIL in the server environment. Email also requires SMTP. Restart all processes, turn on organization notifications and enable each approved channel in Connections. Outbound notices for supported shared events contain routing metadata. Private assignments and account messages stay in the app. Email scheduled reports separately to the signed-in account. Never send a real notification as a connectivity test without approval. Jobs retry with increasing delay. Delivery stops after five attempts and the admin can retry from Connections. Disabling a channel cancels its pending sends when claimed.

## Backup, restore and observability

Live setup generates a separate Fernet BACKUP_KEY. When set, the scheduler creates a compressed encrypted snapshot on its first eligible run and every BACKUP_HOURS thereafter. Defaults are 24 hours and BACKUP_KEEP=14 snapshots. Use one scheduler. Local files go to backups/ and Compose uses the scheduler volume at /var/lib/utias/backups. Protect and replicate this volume off-host. The local volume cannot protect against loss of a host. Keep the application secret and backup key in a separate vault. Check Connections for the last verification.

```sh
.venv/bin/python -m backend.backup create
.venv/bin/python -m backend.backup verify backups/FILE.snapshot
RESTORE_DATABASE_URL=sqlite:///drill.db .venv/bin/python -m backend.backup restore backups/FILE.snapshot
```

Replace FILE with the printed name. For Compose, run the same module with docker compose exec scheduler python -m backend.backup create and the absolute container path for verify. Set the matching Compose project name. Restore on an isolated system using the original APP_SECRET and BACKUP_KEY. RESTORE_DATABASE_URL must point to an empty database. Startup preserves demo or live mode. User sessions and tokens are invalidated. Reissue keys and review queued work and failed deliveries before enabling workers. Verify counts, sample cases, authentication and report downloads before switching traffic. Record restoration time and test whether it meets your business requirements.



Back up PostgreSQL to protected storage, retain the configuration key separately and test restoration in an isolated environment. Run the final two commands only on the separate restore installation, with its worker, scheduler and API stopped. They create a new database and restore into it.

```sh
umask 077
docker compose exec -T postgres pg_dump -U utias -Fc utias > utias.backup
docker compose exec -T postgres createdb -U utias utias_restore
docker compose exec -T postgres pg_restore -U utias --no-owner -d utias_restore < utias.backup
```

Point the isolated backend at the restored database using a separate DATABASE_URL. Check users, reports, sample counts and timelines with outbound integrations disabled. For local SQLite use Python's sqlite3 backup API or stop the process cleanly and copy the database with any WAL sidecars. Preserve and encrypt backups. Use LAST_BACKUP for an external backup when no application snapshot has been recorded.

The public /health/live checks the process. /health/ready checks SQL and configured Redis. Authenticated GET /api/system/health includes worker and scheduler heartbeat, failed jobs, queue depth and storage. /metrics emits plain-text counters for health-authorized callers. Latency and error statistics reflect a rolling process sample. Structured request logs include the request ID, method, status and duration. Correlate them with X-Request-ID. Configure external logs and alerting before operational use.

| Symptom | Check |
| --- | --- |
| Login repeats | Secure cookies require HTTPS. Check the origin and persistent secret. Account lockouts last 15 minutes |
| Empty demo | Confirm DEMO=1 before first bootstrap and verify the selected database |
| Source test fails | Confirm exact alias, server configuration, HTTPS, feed schema, payload size and bearer permissions |
| Queue stops | Inspect worker and scheduler heartbeat, job error, database connectivity and source enabled state |
| No detection alert | Check exact normalized value, verdict, status, score, threshold and watchlist settings |
| Missing email | Confirm non-demo mode, SMTP credentials, sender authorization and port 465 connectivity |
| Browser blank after changes | Rebuild frontend and restart the API. Check /health/ready and inspect failed requests |
| Build fails for lack of space | Reserve sufficient room for Node, dependencies and image layers. Local mode avoids the container build |
