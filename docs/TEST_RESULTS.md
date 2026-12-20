# UTIAS installation and test results

The clean installation used the source ZIP, a fresh local SQLite database, Python 3.12, Node.js 24 and Chromium. The application ran with synthetic data. Python's dependency check passed. The TypeScript and Vite build matched the private preview's frontend files byte for byte.

## Backend

All 15 tests passed. The test client emitted one dependency deprecation warning.

- `test_auth`
- `test_types`
- `test_flow`
- `test_jobs`
- `test_admin`
- `test_tenant`
- `test_catalog_and_assignment`
- `test_collector`
- `test_delivery_retry`
- `test_backup`
- `test_vendor_contracts`
- `test_full_catalog_and_enrichment_job`
- `test_collector_file_checkpoint`
- `test_channels`
- `test_live_setup`

## Browser

All 7 tests passed.

- analyst investigation through PDF export
- all navigation, creation, validation and empty results
- viewer cannot change intelligence or access administration
- import and match internal events
- source sync, job completion and relationship map
- administrator issues and revokes a collector
- filter controls and narrow-screen navigation

## Limits

The checks used a disposable demo. External notification delivery and commercial reputation APIs used simulated responses. Independent production security review, live vendor validation and the final full Compose deployment check remain open. See [the release checklist](RELEASE_CHECKLIST.md).

Run the test commands in [README](../README.md) against an isolated demo installation. The browser tests create and update records.
