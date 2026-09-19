# Requirements

## Functional
- Multi-tenant Organizations, Teams, Users, fixed+custom Roles and permission-based RBAC.
- Project-level permission overrides.
- Email/password authentication with OIDC reserved.
- Scoped API tokens.
- Projects and multiple Threat Models per Project.
- Threat Model templates and Profiles.
- Revision, named Snapshot, Diff, Compare, Restore and Audit.
  - Compare diffs two model revisions from CanonicalModel `snapshot_json`: architecture (elements, flows, boundaries) plus domain summaries (threats, risks, candidates, controls, findings, remediations — id/title/status/severity). Layout-only position/size changes are ignored. Architecture saves, named snapshots, and candidate reviews each write a revision that captures the current workspace, including the full `security` block. Restore writes that block back. Older revisions without `security` do not erase later security records.
- Architecture elements: External Entity, Process, Service, Microservice, Application, Data Store, Queue, API Endpoint, Asset, Data.
- One-way Data Flows; bidirectional communication is represented by two flows.
- Nested Trust Boundaries with membership.
- Independent Threat, Threat Scenario, Risk, Control, Evidence and Finding.
- Finding-backed remediation tasks.
- Threat/Control libraries at Global, Organization and Project levels.
- Rule packs and control packs with immutable versions.
- Taxonomy mappings: STRIDE, CWE, CAPEC, OWASP, ATT&CK, NIST, ISO, Custom.
- Deterministic Threat Engine with Built-in + YAML (built-in expression DSL) + plugin extension.
- Validation Engine separate from Threat Rules.
- Analysis Run history.
- Risk model: default 5×5, configurable and multiple models.
- Risk override with original calculated values preserved.
- Control verification and implementation evidence.
- Import/export, technical/executive reports, dashboard, CLI, REST and SSE.
- Persistent SQLite-backed job system.
- Local storage with S3-compatible abstraction.
- Backup/restore.
