# SQLite Database Design

## Principles
- SQLite is the only v1 database.
- Enable WAL, foreign keys and appropriate busy timeout.
- Use SQLx migrations.
- Keep business-critical fields relational; use JSON only for extensibility.
- Use indexes on organization_id, project_id, model_id, status, severity, created_at and foreign keys.
- Organization-wide search (`GET /search`) uses tenant-scoped `LIKE` queries in v1; FTS5 remains the planned acceleration path for large libraries.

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
threat_models (includes `analysis_policy_json`)
threat_model_members
model_revisions
model_snapshots
architecture_elements
data_flows
trust_boundaries
boundary_memberships
assets
data_objects
relationships
threat_candidates (includes `assignee`)
threats
threat_scenarios
risks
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
integrations
import_drafts (one pending architecture draft per organization+model)
storage_objects

`threat_candidates.taxonomy_json` stores Analyze ATT&CK/other mappings for pending candidates. `threat_candidates.assignee` is an optional free-text review owner.

## SQLite-specific
Use `BEGIN IMMEDIATE` for safe job claiming where needed. Never depend on PostgreSQL-only features. Tenant authorization is enforced by application/repository predicates rather than RLS.
