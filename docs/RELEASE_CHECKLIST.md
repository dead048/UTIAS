# UTIAS project status and release checklist

**The core analyst workflow and clean local installation passed. Production deployment remains pending.** The downloaded source built successfully and passed 15 backend tests and 7 browser tests. The resulting frontend matched the private demo byte for byte. See [test results](TEST_RESULTS.md).

UTIAS stands for Unified Threat Intelligence Aggregation System. Use synthetic data in the demo. Keep operational records and credentials in a separate live installation.

# Completed and verified

**Investigation and reporting.** A browser test signed in as an analyst, found an indicator of compromise (IOC), ran enrichment, reviewed its risk, added a tag and note, created an alert, escalated it to an incident, assigned the case, added a timeline entry and exported a PDF report.

**Search and dashboard.** The database handles filtering, sorting, pagination and dashboard totals. The UI supports saved searches, imports, exports and relationship exploration. Tests checked duplicate records, filter choices, empty results, validation errors and a narrow-screen layout.

**Public intelligence.** Checks reached Feodo Tracker, Emerging Threats and Phishing Army. A separate live-mode run imported five Feodo entries and confirmed a listing during enrichment. A missing listing leaves reputation unknown. The app compares published data without visiting indicator URLs.

**Telemetry and alerts.** The collector reads authorized log exports and checkpoints accepted batches. Tests covered duplicate submissions, encryption of pending data, clearing successful payloads, matching URL hosts to known domains, linking observations on the same asset within 24 hours, and revoking collector access.

**Identity and permissions.** The application includes five default roles, custom roles, password rotation, optional authenticator codes and account management. Tests checked viewer restrictions, responder access to assigned cases, and separation of records between organizations. Use separate installations for independent customers.

**Operations and recovery.** PostgreSQL and Redis checks covered the dashboard, search, filters, job processing and backup verification. An encrypted snapshot was restored into an empty SQLite database. The restore test confirmed record counts, omitted old tokens and refused to overwrite a populated database.

# Implemented with limited verification

**External integrations.** VirusTotal, AbuseIPDB, MalwareBazaar and URLhaus response handling passed tests with simulated data. MISP, TAXII and OpenCTI adapters need validation against the intended servers. Email, Slack, Teams and webhook tests used simulated destinations. The retry test verified that a failed delivery can later succeed.

**Additional workflows.** Threat actors, malware families, campaigns, watchlists, source scheduling, report scheduling, audit logs, system health and the Connections page are implemented. The browser suite visited the main navigation and tested selected actions. Full coverage of every role, page action, export format and failure state remains open.

**Performance.** One SQLite run with 10,005 indicators measured 165 ms for the overview, 20 ms for exact search, 33 ms for substring search and 23 ms for a page of 50 records near the end of the list. These measurements describe one local run. Concurrent-user capacity remains unknown.

# Remaining work in priority order

## 1. Complete the Docker release check

Rebuild the final six-service Docker Compose stack from a fresh extraction. Verify service health, repeat the analyst workflow, check the live setup script in the backend image and confirm that the scheduler can write to the backup volume.

## 2. Validate a private staging deployment

- Create a fresh live database, configure the HTTPS origin and secure cookies, disable demo access, rotate bootstrap credentials and enable administrator MFA. Confirm sign-in, recovery, session expiration and role changes.

- Connect only approved providers. Verify one expected listing, one unknown result and one provider failure. Confirm paging, rate limits, source freshness and job recovery for each enabled integration.

- Test an authorized log export through the real collector. Restart it, replay a batch and confirm it creates no duplicate detection. Check an expected match, a benign event and a suppressed alert.

- Send approved test notifications to each enabled destination. Verify receipt, retry behavior, scheduled report delivery and password-reset email. Keep unused channels disabled.

## 3. Complete production readiness checks

- Replicate encrypted backups off the application host. Restore a scheduled snapshot into an isolated PostgreSQL instance. Check users, timelines, reports and counts, reissue credentials and record recovery time and potential data loss.

- Test realistic concurrent searches, large imports, exports and worker backlogs. Agree acceptable response times and queue delays before testing. Record results and resolve any missed targets.

- Review access across all five roles and custom permissions, including shared notes, saved reports and reassigned cases. Complete independent security and privacy review, document retention decisions, and verify monitoring and rollback procedures.

- Finish the page-by-page review on desktop and mobile, including keyboard navigation, accessibility, loading, empty and error states. Record the expected and observed outcome for each required action.

**Release decision.** Use the build for controlled evaluation. Approve operational use only after package verification, staging checks and recovery evidence are complete for the chosen deployment. Enterprise single sign-on, database row-level security and switching between organizations are outside the current implementation.

# Where to resume

The project includes `README.md`, `docs/ARCHITECTURE.md`, `docs/OPERATIONS.md` and `docs/SECURITY.md`. The main test evidence is reproducible from `tests/test_api.py` and `frontend/tests/app.spec.ts`.

From the extracted `utias` directory, use `sh start.sh` for the local demo or `sh start.sh --docker` for Compose. Run browser tests against a disposable demo because they create records. For live setup, use `python3 scripts/configure.py --live` in a separate fresh installation and follow the operations guide.
