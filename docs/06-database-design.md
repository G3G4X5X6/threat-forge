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
threat_models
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
threat_candidates
threats
threat_scenarios
risks
risk_treatments
controls
control_implementations
verifications
evidence
findings
remediation_tasks
references
taxonomy_items
threat_library_items
control_packs
rule_packs
rule_versions
analysis_runs
analysis_results
rule_exceptions
jobs
api_tokens
audit_events
integrations
storage_objects

## SQLite-specific
Use `BEGIN IMMEDIATE` for safe job claiming where needed. Never depend on PostgreSQL-only features. Tenant authorization is enforced by application/repository predicates rather than RLS.
