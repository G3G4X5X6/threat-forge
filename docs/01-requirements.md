# Requirements

## Functional
- Multi-tenant Organizations, Teams, Users, fixed+custom Roles and permission-based RBAC.
- Project-level permission overrides.
- Email/password authentication with OIDC reserved.
- Scoped API tokens.
- Projects and multiple Threat Models per Project.
- Threat Model templates and Profiles.
- Revision, named Snapshot, Diff, Compare, Restore and Audit.
  - Compare is architecture-scoped: two model revisions are diffed from CanonicalModel `snapshot_json` (elements, flows, boundaries — add/remove/change of name and key attributes). Layout-only position/size changes are ignored. Threat/risk/candidate historical compare is a later enhancement because those domain objects are not stored in revision snapshots yet.
- Architecture elements: External Entity, Process, Service, Microservice, Application, Data Store, Queue, API Endpoint, Asset, Data.
- One-way Data Flows; bidirectional communication is represented by two flows.
- Nested Trust Boundaries with membership.
- Independent Threat, Threat Scenario, Risk, Control, Evidence and Finding.
- Finding-backed remediation tasks.
- Threat/Control libraries at Global, Organization and Project levels.
- Rule packs and control packs with immutable versions.
- Taxonomy mappings: STRIDE, CWE, CAPEC, OWASP, ATT&CK reserved, NIST, ISO, Custom.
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
