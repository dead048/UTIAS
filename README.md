# UTIAS · Unified Threat Intelligence Aggregation System

UTIAS helps security teams collect threat indicators, match them against authorized log exports, investigate alerts, and document incident response. The React dashboard connects to a FastAPI backend. Local installations use SQLite. Docker Compose runs PostgreSQL, Redis, a worker, a scheduler, the API and Nginx.

**Try the demo with synthetic data.** The demo runs without vendor keys. Before connecting real feeds, review the [security model](docs/SECURITY.md) and [release checklist](docs/RELEASE_CHECKLIST.md).

The previous Express and tRPC implementation is preserved in [legacy/](legacy/README.md). Run the commands below from the repository root. The new app uses a separate database and does not import the legacy database automatically.

## Package contents

- [Release status and remaining work](docs/RELEASE_CHECKLIST.md)
- [Clean installation and test results](docs/TEST_RESULTS.md)
- [Architecture](docs/ARCHITECTURE.md), [operations](docs/OPERATIONS.md) and [security](docs/SECURITY.md)
- [OpenAPI specification](examples/openapi.json) and [sample data](examples/)

## Install and run

Use Python 3.12 and Node.js 22.12 or newer with npm. The first installation downloads dependencies. The setup script preserves existing configuration.

```sh
git clone https://github.com/dead048/UTIAS.git
cd UTIAS
```

### Linux, macOS and WSL2

Install the Python venv package if your distribution provides it separately.

```sh
sh start.sh
```

For subsequent starts, run `.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 3000 --no-access-log`.

### Windows PowerShell

```powershell
py -3.12 scripts/configure.py
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Push-Location frontend
npm.cmd ci
npm.cmd run build
Pop-Location
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 3000 --no-access-log
```

To start again on Windows, run the last command from the repository root.

### First sign-in

Open [the dashboard](http://127.0.0.1:3000) and use the [demo accounts](#demo-accounts) below. The API creates the database and synthetic records on first startup. Stop the local process with Ctrl+C.

### Six-service deployment

With Docker Compose v2 and Python 3 installed, use the following instead. Use a private host. Change WEB_PORT in .env to avoid an occupied port. The database in the Docker volume is independent of local mode.

```sh
sh start.sh --docker
docker compose ps
docker compose logs --tail 60 backend worker scheduler
```

Use `docker compose stop` to stop the services.

The bootstrap writes independent random APP_SECRET and DB_PASSWORD values. If you manually copy .env.example, fill both with 32 random bytes encoded in hex before starting. Configure a private listener or firewall before running any demo. A demo password reset displays its code in the client.

## Start a separate live installation

Use an **unused directory, Compose project name and database** on a private host behind an HTTPS gateway. Run these commands from a fresh extraction. The setup prompts for your public HTTPS origin, email and temporary admin password. It writes generated secrets to a permission-restricted .env. Preserve the original APP_SECRET and BACKUP_KEY separately in a secure vault.

```sh
python3 scripts/configure.py --live
docker compose -p utiaslive build
docker compose -p utiaslive run --rm --no-deps backend python scripts/preflight.py
docker compose -p utiaslive up -d --wait
```

Use a distinct WEB_PORT if the demo is running. Forward the private TLS gateway to that loopback port. Sign in through HTTPS and change the temporary password. Enable TOTP in Profile. Rename the initial account and organization in Administration. Disable vendor disclosure until your organization approves it. See Operations for SMTP, approved destinations, backup recovery and a log collector example. The preflight checks configuration only.

## Demo accounts

All five use **ChangeMe123!**. Sign out using the avatar menu to change roles. The local demo starts at sign-in. Keep this installation private.

| Account | Access |
| --- | --- |
| admin@utias.local | Full administration, sources, jobs, health, permissions, deletion and audit |
| analyst@utias.local | Intelligence, alerts, incidents, detection, watchlists and reports |
| responder@utias.local | Reviews assigned alerts and incidents, produces reports on assigned records |
| hunter@utias.local | Intelligence, watchlists, telemetry and reports |
| viewer@utias.local | Read access to intelligence and existing reports, personal searches and notifications |

## New operational controls

- **Connections** checks published lists, shows the state of API keys without revealing them, issues collector tokens and manages delivery retries.
- **IOC Intelligence** supports full-database queries and queued enrichment for up to 25 selected records. Open an indicator to compare its observations.
- **Ingestion Jobs** shows feed, enrichment, telemetry and scheduled report work. **System Health** includes queue status and the latest verified backup.
- The **Incident Responder** role is limited to assigned cases and alerts. Other readers retain shared workspace visibility as described in the security guide.

## Walk through an investigation

1. Sign in as the analyst. Search for `192.0.2.42` and open its record. Re-enrich it, inspect the weighted calculation, add a tag and enter a note.
2. Create an alert, set it to In Review and escalate it. Give the incident a title and assign Jordan Lee. Add a timeline event and an evidence reference. Generate an incident report. Download PDF or JSON.
3. In Internal Detection, upload examples/events.csv. Confirm the field mapping. Matching is exact after normalization. An observation creates an alert when the indicator is active, exceeds or meets the risk threshold and has no benign override.
4. As administrator, open Data Sources, select a simulated source, test it and choose Sync now. Inspect its job, source totals and audit history. Import examples/indicators.json twice to check deduplication.
5. Use Correlations to move from a campaign into its profiles. Select a node to expand it and use the legend links for details. Confidence is a heuristic for review.

## Build and verify

```sh
.venv/bin/python -m backend.db
.venv/bin/python -m backend.seed
.venv/bin/python -m pytest -q
.venv/bin/ruff check backend tests
.venv/bin/ruff format --check backend tests
cd frontend
npm ci
npm run lint
npm run build
npx playwright install chromium
npm test
```

The Python tests use a temporary database. Browser tests require a running disposable demo at the default address and **create records**. Set BASE_URL to use a different address and CHROMIUM to point to an installed browser. npm run build runs TypeScript before Vite. For development, run Uvicorn with --port 3100 and use npm run dev in frontend. Vite forwards API calls to port 3100.

## Project guide

- docs/ARCHITECTURE.md covers component boundaries, data flow, the route map, scoring, and the implementation plan.
- docs/OPERATIONS.md covers the API, integrations, credentials, migrations, backups and troubleshooting.
- docs/SECURITY.md explains trust boundaries, controls and remaining work.
- Interactive API documentation is at /docs. The machine-readable description is at /openapi.json.
- The bundled map uses Natural Earth geography through world-atlas. Labels and incidents in this dataset are simulated and imply no factual attribution. The map expresses country volume rank, not evidence of malicious intent.

Use only data you are authorized to process. Treat alerts as leads that require human validation.
