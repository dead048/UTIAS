# UTIAS Requirements

## Product goal
UTIAS is a unified threat intelligence workspace for security analysts. It aggregates indicators of compromise (IOCs), enriches them with source and reputation context, correlates related indicators, and presents actionable alerts without exposing provider credentials to the browser.

## MVP delivered in this milestone
- Operational dashboard with monitored indicators, critical alerts, source health, and ingestion activity.
- IOC inventory with type, value, severity, confidence, source, first seen, and last seen fields.
- Deterministic demo data for safe evaluation; no external threat-feed calls or destructive scanning.
- Risk scoring visualized as a 0–100 score with clear severity bands.
- Alert triage preview, including acknowledge and investigation actions in the UI.
- Responsive dark analyst-console visual system with keyboard-accessible controls.
- GitHub-ready documentation and environment-safe configuration patterns.
- Validated server-side IOC ingestion with bounded batches, normalization, deduplication, deterministic reputation enrichment, alert creation, and audit events.
- Safe source adapter seam with a deterministic demo adapter and a bounded STIX 2.1 bundle adapter; no arbitrary browser-side feed fetching.

## Next increments
1. Persist IOC, source, enrichment, and alert records in Drizzle/MySQL with migrations.
2. Add authenticated analyst workspaces and role-based authorization.
3. Add approved server-side live connectors for TAXII, AbuseIPDB, URLhaus, AlienVault OTX, and internal SIEM exports; credentials belong in managed secrets and outbound hosts require an allow-list.
4. Add correlation graph, evidence trail, retention policies, and transactional bulk ingestion jobs.
5. Add notification policies, scheduled reports, CSV/JSON export, and incident case management.
6. Add security regression tests, dependency scanning, rate limiting, audit logging, and deployment runbook.

## Security requirements
- Never ship provider API keys or database credentials to the client.
- Validate and normalize IOC input server-side; reject malformed or oversized values.
- Use parameterized queries through Drizzle; never concatenate SQL.
- Enforce authentication and least-privilege authorization before multi-user persistence.
- Apply secure headers without breaking the managed Preview iframe; do not use frame-denying headers.
- Rate-limit ingestion and enrichment jobs; constrain outbound requests to approved connectors.
- Treat threat intelligence as untrusted input: escape UI output and do not render arbitrary HTML.
- Maintain an audit trail for ingestion, scoring changes, triage actions, and exports.
- Provide deletion/retention controls and avoid storing raw payloads longer than needed.

## Free-plan delivery guardrails
Keep the core demo deterministic and local-first, avoid paid external APIs, generate only one implementation slice per turn, and defer live feed configuration until the user supplies the target providers and deployment requirements.
