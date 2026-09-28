# SQLite Database Design

## Principles
- SQLite is the only v1 database.
- Enable WAL, foreign keys and appropriate busy timeout.
- Use SQLx migrations.
- Keep business-critical fields relational; use JSON only for extensibility.
- Use indexes on organization_id, project_id, model_id, status, severity, created_at and foreign keys.
- Organization-wide search (`GET /search`) uses tenant-scoped `LIKE` queries in v1 for projects, models, threats, scenarios, findings, remediation tasks, risks, controls, pending candidates, assets, data objects, evidence, comments, external references, rule exceptions, and library items. Those model records open the matching tab with that record selected. Assets and data objects both open the Assets tab. Evidence and references open the Evidence tab. Comments open the Activity tab. Rule exceptions open the Review tab. Accepted, rejected, and suppressed candidates are omitted. FTS5 remains the planned acceleration path for large libraries.

## Important tables
organizations
users
teams
roles
permissions
role_permissions
team_members
project_members
projects
threat_models (includes `analysis_policy_json` and `gate_policy_json`; a null gate policy means the platform release defaults)
threat_model_members
model_revisions
model_snapshots
architecture_elements
data_flows
trust_boundaries
boundary_memberships
assets
data_objects
threat_candidates (includes `assignee`)
threats
threat_scenarios
risks (scoring_method plus the calculated/override breakdown JSON and their scores; `original_*` holds the first score once a risk is re-scored)
risk_treatments
controls
control_implementations
verifications
evidence
findings (optional `fingerprint` unique per organization+model for SARIF dedup)
remediation_tasks
references
taxonomy_items (ATT&CK rows add item_kind, parent_key, short_name, tactics_json, revoked)
attack_catalog (singleton Enterprise catalog metadata)
threat_library_items
control_packs
controls (catalog: objective, implementation_guidance, verification_procedure, evidence_requirements, taxonomy)
rule_packs
rule_versions
analysis_runs
analysis_results
rule_exceptions
jobs
api_tokens
audit_events
import_drafts (one pending architecture draft per organization+model)
storage_objects

No table stores a generic graph edge: `DataFlow` is a first-class object and other semantic relationships are domain-specific (see Domain Model). A `relationships` table from the initial migration was never populated and is dropped by `0017`; the same migration drops the placeholder `integrations` table, which no code path referenced. An integration feature will add its own tables when it lands.

`threat_candidates.taxonomy_json` stores Analyze ATT&CK/other mappings for pending candidates. `threat_candidates.assignee` is an optional free-text review owner. `rule_exceptions` stores a model-scoped rule id, reason, and optional expiry that Analyze consults before writing new candidates. `analysis_results.payload_json` stores one row per rule hit for an analysis run, including hits skipped by an active exception (`disposition` `recorded` or `skipped_exception`). `references_table` stores an external title and `http(s)` URL for a record on one model (`model_id`, `related_type`, `related_id`). `threat_model_members` stores a user and role that authorize only that model. `team_members` is a plain `(team_id, user_id)` roster: teams group people for organization and reporting and are deliberately not an authorization scope (see Domain Model), so it carries no role and no query consults it for permissions.

## SQLite-specific
Use `BEGIN IMMEDIATE` for safe job claiming where needed. Never depend on PostgreSQL-only features. Tenant authorization is enforced by application/repository predicates rather than RLS.
