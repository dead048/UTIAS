# Security model and limitations

## Intended boundary

Use the delivered application as a functional internal evaluation build. The preview contains public demo credentials, an automatic admin session and visible recovery codes. Anyone with access to that demo can change its records. Do not enter sensitive data. Never expose demo mode to the public internet. Treat intelligence as untrusted and corroborate conclusions independently before acting.

Administration is a high-trust role. Each account belongs to one organization. Authorization resolves the current role on the server. Queries and changes are scoped by the authenticated organization. Identity and token tables use separate foreign keys. The permissions map controls writes, plus read access for administration, audit, health and sources. Ordinary readers share organization intelligence and reports. The protected Incident Responder role limits alert and incident queries, linked records, reports and changes to assigned work. New assignments use account IDs. Legacy records may resolve by display name. Existing information in shared IOC notes, exported files and frozen report snapshots remains visible according to its own access rules. The application tracks notifications read by each user.

One installation serves one trusted organization. Use independent databases, process environments, secret stores and Compose projects for separate customers. No tenant selector or federated identity is implied. Server-managed integrations, scheduling, rate settings, log storage and backups are installation-wide.

## Threat model

| Risk | Implemented control | Residual work |
| --- | --- | --- |
| Account takeover | Argon2 password hashes, temporary lockouts, 15-minute signed access cookies, rotating refresh tokens, optional encrypted TOTP configuration and revocation | Require HTTPS, tune origin and proxy policy, enforce MFA where necessary, add enterprise identity controls and test recovery |
| Unintended writes | HTTP-only SameSite cookies, JSON request policy, cross-site request checks, permission checks, confirmation dialogs and database transactions | Validate the actual gateway, limit allowed origins and review destructive workflows with the data owner |
| Cross-organization disclosure | Tenant-scoped lookups, role validation, resource checks and an isolation regression test | Add database row-level policies, tenant-specific limits and adversarial access reviews before shared hosting |
| Exposure of feed credentials | Operator-controlled environment references. No arbitrary feed URL is accepted by the browser. Redirects are disabled | Isolate network egress, review every allowed endpoint and rotate keys. Do not put credentials into IOC values or references |
| Untrusted indicators and files | No active visits or execution, client extension and MIME checks, server validation and limits, parameterized ORM queries, text rendering and formula-safe CSV output | Apply gateway request ceilings and independent schema validation to all upstream integrations. Avoid secret-bearing event exports |
| Inaccurate intelligence | Source labels, score contributions, history, analyst verdicts, suppression and feedback | Review input quality, spoofed context, duplicate source aliases, stale scores, bias and heuristic confidence. No automatic blocking is implemented |
| Evidence integrity | Append-only event and audit interfaces, frozen report data, stable identifiers and timestamps | Use external immutable audit storage, trusted evidence repository, restricted report retention and monitored backups |
| Resource exhaustion | Request counters, bounded feed payloads, import limits, retry delays and dead letters | Add per-tenant quotas, worker resource isolation, job idempotency and production load testing |

## Before operational deployment

- Build a fresh environment with DEMO=0, PREVIEW=0, DEBUG=0 and SECURE_COOKIES=1. Set a unique secret, bootstrap administrator and database password. Never reuse the demo database. Test password rotation, TOTP, revocation, reset delivery and role restrictions.
- Restrict network ingress. Terminate TLS at the organization's gateway, configure trusted proxy identity forwarding and review response headers for both the static site and the API. Static delivery through Nginx needs the gateway's security header policy. Restrict /docs, /openapi.json and health endpoints to approved users and monitors.
- Audit dependency versions and container images, supply a managed secret store, monitor key expiration, and use a least-privilege runtime database account separate from migration privileges. Plan secret rotation with re-enrollment of encrypted authenticator data.
- Approve data handling, retention, export rights and backups. Remove sensitive fields before import. Incident evidence is a text description or reference. Store binaries only in a separately approved evidence system.
- Test the deployment with authorized representative data and expected concurrency. Run restore drills. Validate the actual SMTP and vendor contracts before depending on email, confidence or ingestion freshness.

## Known functional limits and next priorities

1. **External services.** Public feed checks contact the fixed publishers. Vendor requests require opt-in and send eligible indicator values. Full URL submission requires a second switch. Strip private identifiers, internal hostnames, credentials and sensitive query values upstream. Fixture tests cannot establish subscription entitlement, provider availability or delivery to an actual inbox.
2. **Capacity.** SQL handles catalog queries. Broad substring queries, large exports, report generation and encrypted database snapshots can consume substantial memory. Use native PostgreSQL backup infrastructure for large installations and benchmark actual concurrency before deployment.
3. **Queues.** Each telemetry batch is unique per account, source and client key. Delivery is at least once. A timeout after successful receipt can cause a duplicate, so deduplicate on the supplied delivery ID. Rotate collector keys and remove expired or failed payloads under an approved retention policy.
4. **Deployment controls.** The offline preflight checks flags and secret configuration. It does not validate TLS termination, actual network policies, a disaster recovery site, independent assurance or compliance. The app has local identities and TOTP. Dedicated enterprise SSO and database row-level security are outside this release.
5. **Reports and assessment.** Section choices apply to PDF. Report templates share summary and risk logic. Scheduled report filters use fixed dates. The country map has a finite set of country centers. Analytics show observed records, not global prevalence. Risk age is updated on scoring events. Scores and relationships are heuristic. Review time-dependent signals before taking action.
6. **Release assurance.** The functional suite checks the principal analyst journey and selected error states. It does not establish exhaustive input coverage, compliance, accessibility certification, performance guarantees or readiness for sensitive incident data.
