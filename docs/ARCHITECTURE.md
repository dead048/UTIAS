# Architecture and project plan

## Scope and design decisions

UTIAS supports a security operations team from first observation through investigation, escalation and reporting. The initial system targets one organization per installation and a few thousand indicators. Each user belongs to one organization. Users share intelligence, cases and report history inside it. The preview and all quick-start accounts are for synthetic data.

The UI uses React, TypeScript, React Router, TanStack Query, Recharts, Lucide, native dialogs and shared CSS. World geography is precomputed in frontend/map.mjs and ships as a local vector layer. The browser uses no remote font or map providers. Graph nodes represent stored records or passive relationships. Blue identifies actions, neutral panels contain data, and severity bars combine text with color.

## Runtime boundaries

```text
 Analyst browser
     |
     | same-origin HTTPS via the operator's TLS gateway
     v
 Nginx -------------------------- React production assets
     |
     | REST /api and event stream
     v
 FastAPI ------------------------ Redis request counters
     |
     | SQLAlchemy transactions
     v
 PostgreSQL <-------------------- Scheduler
     ^                                |
     | durable jobs and snapshots     | polling and retention
     |                                |
     +---------------------------- Worker
                                      |
                               configured HTTPS feeds
                               optional SMTP over TLS
```

Local mode replaces Nginx with FastAPI static delivery, PostgreSQL with SQLite WAL and Redis with an in-process counter. Worker and scheduler threads share the API process. Compose splits these roles into six services. The job queue lives in SQL so job metadata can commit with related records. PostgreSQL row locks allow the worker to claim a queued job. Redis is used for rate limits. Use one scheduler.

## Data flow

```text
 Demo provider / approved feed / CSV or JSON / manual IOC
       -> validate and canonicalize
       -> upsert by organization and typed value
       -> source observation + context + weighted score
       -> watchlist comparison -> alert + notification

 Authorized event export -> browser field mapping -> normalized value
       -> exact match -> detection and asset reference
       -> threshold / suppression check -> alert
       -> analyst review -> incident + evidence references
       -> timeline -> frozen report -> PDF, CSV or JSON

 API action -> role and tenant checks -> SQL transaction -> audit record
       -> notification count stream -> query refresh
```

Imports, manual enrichment, exact event matching, immediate reports and record operations run in the initiating request. Feed polling, selected IOC enrichment, collector batches, delivery and scheduled reports use the worker. The UI polls jobs every three seconds. A notification event refreshes queries, with a periodic workspace refresh as a fallback. The overview uses an organization-scoped snapshot. Data shown on an IOC may differ from an older report, which preserves its original rows.

## Route and workflow map

| Browser path | Main workflow | Access |
| --- | --- | --- |
| /login, /forgot-password, /reset-password | Password sign-in, optional TOTP challenge, recovery, first password change | Public entry |
| / | Summary, trends, time filters, origins, recent alerts, breakdown tabs and report creation | Read |
| /iocs and /iocs/{id} | Lookup, date and source filters, saved queries, imports, verdicts, scoring, enrichment, tags, notes and suppression | Read, intel to write, delete for removal |
| /alerts and /alerts/{id} | Review, assign, bulk status updates, snooze for one hour, dismiss, resolve or escalate | Read, alerts to write |
| /incidents and /incidents/{id} | Owner, team, assets, priority, linked records, timeline, evidence reference, remediation, closure and reopening | Read, incidents to write |
| /actors, /malware, /campaigns | Profiles, references, associations, timeline and exports. Append /{id} for details | Read, intel to write |
| /correlations?root={id} | Select a record, filter edges or nodes, zoom, drag, expand, open a profile, switch to timeline, export PNG or JSON | Read |
| /watchlists and /watchlists/{id} | Record selections, asset names, risk threshold, matches and notification preferences | Read, watch to write |
| /data-sources and /data-sources/{id} | Source status, polling interval, adapter alias, connection test, immediate sync and history | Sources |
| /jobs and /jobs/{id} | Inspect counts, progress and results, cancel queued jobs, retry failed jobs | Sources |
| /detections and /detections/{id} | Import structured event exports, map columns, inspect match and linked alert, mark false positives | Read, detect to import, alerts to change linked alert |
| /reports and /reports/{id} | Generate a dated snapshot, select PDF sections, preview 20 rows, download all rows, deliver or remove | Read, reports to generate |
| /schedules | Repeat every 1–365 days, pause, resume and remove | Reports |
| /connections | Provider checks, delivery state, collector keys, batch progress and recovery status | Admin |
| /administration | Users, roles, permission cloning, API keys, organization, quotas, scoring and retention | Admin |
| /audit-logs | Search and inspect audit events, filter and export | Audit |
| /system-health | API latency, errors, SQL storage, queue, worker, scheduler and source status | Health |
| /profile | Manage password and authenticator | Signed-in user |

## Data model and code ownership

| Module | Responsibility |
| --- | --- |
| backend/db.py | SQL schema, version migration, UUIDs, unique constraints, relationships, organization configuration and shared audit helpers |
| backend/auth.py | Sign-in, rotating sessions, key authorization, resets, TOTP and SMTP |
| backend/intel.py | IOC types, normalization, demo provider, feed parsing, weighted score, matching and watchlist alerts |
| backend/catalog.py | SQL filtering, assignment restrictions, totals and time buckets |
| backend/providers.py | Public list cache, passive reputation adapters and configured HTTPS feeds |
| backend/stream.py and scripts/collector.py | Checkpointed log forwarding, idempotent submission and encrypted payloads |
| backend/delivery.py and operations.py | Outbox, channel settings, credentials and connector diagnostics |
| backend/backup.py | Consistent encrypted snapshots, retention and isolated recovery |
| backend/service.py | Central permissions, validated domain writes, user administration and graph inference |
| backend/reports.py | Query filters, report snapshots, PDF canvas and safe CSV/JSON serialization |
| backend/worker.py | SQL queue claims, retries, dead letters, scheduled reports, heartbeat and expiration |
| backend/main.py and schema.py | HTTP routes, OpenAPI expansion, metrics, middleware, static assets and SSE |
| backend/seed.py | Idempotent bootstrap with deterministic sample associations and relative timestamps |
| frontend/src | main.tsx owns routing and session state. core.tsx owns shared components. Overview, Table, Forms and Pages implement product workflows |

Organizations own users, roles, tokens, records, timeline events, relationships, report snapshots and audit events through organization foreign keys. Users reference roles. Tokens reference users. Relationships reference a pair of records and carry a reason and confidence. Timelines and snapshots reference their parent records. Heartbeats and schema versions are installation-wide.

This is a hybrid relational model. Indicators, alerts, incidents, jobs, watchlists, profiles, detections and sources share the records table. The kind, name, status, severity, organization, creation time and deletion flag are relational fields. Type-specific attributes, tag collections, source names, profile metadata and some associations use JSON. Key indexes cover organization, kind, creation time, status, names and deduplication. PostgreSQL also has a name search index. SQL applies access scope and filters before counting, sorting and paging. Search includes normalized names and JSON text. Exact name searches can use the tenant name index. Substring queries may scan the filtered collection. The console caches up to 250 recent rows per large collection. Filter choices, relationship lookups, search and dashboard totals use dedicated queries. Exports fetch pages of 500.

## Risk model

Each component contributes weight times a factor between zero and one, divided by the sum of all weights and multiplied by 100. Risk assessment shows the individual points. Weights default to reliability 10, source diversity 8, age 6, recent activity 6, reputation 24, malware 6, actor 4, campaign 4, internal match 8, confidence 12, analyst verdict 8 and feed severity 4. Three unique source names saturate diversity. Age and recency decay exponentially with 30-day and seven-day constants. A benign verdict sets zero. A malicious verdict applies a floor of 80. Results round to an integer. Recalculation occurs on observation, enrichment, verdict, detection, linking or a weight change.

| Score | Severity |
| --- | --- |
| 0–19 | Informational |
| 20–39 | Low |
| 40–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

Exact host matching also checks URL and email domains. Different indicators observed on the same named asset within 24 hours of ingestion are linked using up to 12 previous detections. Unknown assets are excluded from that rule. Correlation uses explicit relationships plus shared profile names, hostnames, DNS, TLS, ASN, tags, sources, asset and time proximity. Confidence is a deterministic ranking heuristic. The explorer limits the first view to 14 connections and IOC lookup returns up to 60 ranked candidates. These are investigative leads. No network probe is made.

## Delivery plan and release gates

| Phase | Implemented | Gate for broader deployment |
| --- | --- | --- |
| Foundation | Local bootstrap, Compose, authentication, roles, migrations, demo records | Isolated staging environment, access review and clean non-demo initialization |
| Intelligence | Typed ingestion, deduplication, profiles, passive enrichment, scoring and graph | Validate each provider contract, data provenance and scoring thresholds with the SOC |
| Response | Telemetry import, watchlists, alert triage, incident records, references and reports | Agree escalation rules, privacy retention and assignment scope. Exercise a recovery drill |
| Operations | Scheduler, worker, retries, health checks, audit events, exports and API keys | Restore a backup, test queue recovery, automate monitoring, verify delivery and timeouts |
| Scale and assurance | Automated functional tests, role checks, responsive views and build scripts | Production concurrency and accessibility testing, independent security and privacy review |

## Developer workflow

Run the tests in README before changing the domain model. Add a migration version before evolving a live table. Add required permissions to the central map, constrain write fields, scope every query to the signed-in organization, then add the browser route and a regression test for authorized and denied users. Use only artificial fixtures and keep secrets outside source control. Rebuild map geometry with node map.mjs in frontend if the atlas changes. Review every new connector for outbound destinations, parsing limits and data retention.
