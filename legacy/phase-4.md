# Phase 4 — visualization, alerting, and automated reporting

## Delivered

UTIAS now includes workspace-scoped summary aggregation, persistent alert acknowledgement, report rendering, report-run history, and report schedule storage. Reports can be rendered as JSON, CSV, or Markdown. The dashboard exposes a protected Markdown report download action and retains the existing risk, confidence, severity, source-health, and alert visualizations.

High-confidence ingestion alerts are persisted by the phase 3 pipeline. Analyst acknowledgement now updates the alert record to `acknowledged`, assigns it to the authenticated analyst, and records an audit event.

## Automated scheduling boundary

`report_schedules` stores a validated six-field UTC cadence, format, workspace, creator, optional Heartbeat task identity, and last-run state. `report_runs` stores idempotent execution output and status. The application is ready for the platform Heartbeat callback and task registration after publication; no schedule was registered automatically in this development phase, and no email/webhook delivery was enabled.

This prevents accidental external delivery and keeps provider secrets out of the repository. A future rollout should publish the callback-containing version first, register the Heartbeat task against `/api/scheduled/reports`, persist the returned task UID, and verify a completed run before enabling outbound destinations.

## Validation

- `pnpm check` passed.
- `pnpm test` passed: 3 files, 12 tests.
- `pnpm build` passed.
- `/api/health` returned OK.
- `/manus-routes.json` returned valid JSON.
- Protected report history returned HTTP 401 without authentication.
- Baseline security headers remained present.
