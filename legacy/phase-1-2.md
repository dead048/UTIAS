# Phase 1–2 implementation notes

UTIAS now has additive database entities for workspaces, workspace memberships, intelligence sources, normalized indicators, alerts, indicator enrichments, and audit events. The tenant boundary is the workspace membership: protected procedures resolve the signed-in Manus user, provision a default workspace if needed, and only then query workspace-scoped records.

Manus OAuth remains the only authentication provider. No email/password flow or client-side role switch is introduced. Membership roles are `owner`, `manager`, and `analyst`; application administrators are still governed by the existing user role and `adminProcedure`.

The next safe step is to add ingestion mutations with Zod validation, server-side provider adapters, and isolated database tests. Migrations run against the managed MySQL database selected for this project, so schema changes should be treated as shared development/production changes and never tested with destructive fixtures.
