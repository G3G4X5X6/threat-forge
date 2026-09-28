# Requirements

## Functional
- Multi-tenant Organizations, Teams, Users, fixed+custom Roles and permission-based RBAC.
- Project-level permission overrides.
- Email/password authentication with OIDC reserved.
- TOTP second factor (RFC 6238) with single-use recovery codes, per-account enable/disable, and encrypted secret storage. Enrolment is refused when no `THREAT_FORGE_ENCRYPTION_KEY` is configured.
- Scoped API tokens.
- Projects and multiple Threat Models per Project.
- Threat Model templates and Profiles.
- Revision, named Snapshot, Diff, Compare, Restore and Audit.
  - Compare diffs two model revisions from CanonicalModel `snapshot_json`: architecture (elements, flows, boundaries), inventory (assets, data objects), review records (comments, references, rule exceptions, treatments, verifications, evidence), plus domain summaries (threats, risks, candidates, controls, findings, remediations — id/title/status/severity). Layout-only position/size changes are ignored. Architecture saves, named snapshots, and candidate reviews each write a revision that captures the current workspace, including the full `security` block and `architecture_locked`. Restore writes that block, the lock, and lifecycle `status` back. A locked model can be restored by a caller who holds `model.lock`. Restoring status does not walk the transition graph and does not fire the publish analysis trigger. Older revisions without `security` do not erase later security records. A revision without `architecture_locked` or `status` leaves the live value alone.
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
- Risk model: three selectable scoring methods — DREAD (default; five factors, each 1–10, summed), CVSS v3.1 (the eight base metrics), and Likelihood × Impact — each with an organization-configurable ladder and organization default.
- Risk override with original calculated values preserved.
- Control verification and implementation evidence.
- Import/export, technical/executive reports, dashboard, CLI, REST and SSE.
- Persistent SQLite-backed job system.
- Local filesystem storage behind a `StorageBackend` seam (put/get).
- Backup/restore.
