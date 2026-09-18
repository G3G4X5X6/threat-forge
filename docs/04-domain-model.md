# Domain Model

## Core entities
Organization, User, Team, Role, Permission, Project, ThreatModel, Revision, Snapshot, ArchitectureElement, DataFlow, TrustBoundary, Relationship, Asset, Data, ThreatCandidate, Threat, ThreatScenario, Risk, RiskTreatment, Control, ControlImplementation, Verification, Evidence, Finding, RemediationTask, Reference, TaxonomyItem, Rule, RulePack, RuleVersion, ThreatLibraryItem, ControlPack, RiskModel, AnalysisRun, Job, AuditEvent, API Token, Integration.

## ThreatModel
Lifecycle status plus kit `profile`. `analysis_policy_json` stores `{on_save, on_publish, schedule_hours}`; `GET` serializes it as `analysis_policy`. `PUT /threat-models/{id}/analysis-policy` requires `analysis.run`. Default is all automatic triggers off.

## ArchitectureElement
Core structured fields: id, model_id, type, subtype, name, description, position, dimensions, tags, properties_json, timestamps.
Properties are extensible JSON; security-critical rule inputs should be normalized/stable (`internet_exposed`, `authentication.required`, `authorization.required`, `encryption.at_rest` / `encryption.enabled`, `public`, `privileged`, `host_network`, `csrf_protection`, `secure_cookies`, `mtls`, `mass_assignment`, `audit_logging`, `rate_limiting`). Canonical Analyze context also exposes `in_trust_boundary` from membership (`boundary_ids` non-empty). Protective flags `csrf_protection`, `secure_cookies`, `mtls`, and `authorization.required` default on so Analyze only fires when the model records them as absent.
`type` is a string: DFD stamps (`external_entity`, `process`, `application`, `api_endpoint`, `microservice`, `data_store`, `queue`) plus a kit-agnostic `text` annotation. Text elements display `name` on the canvas and are not data-flow or STRIDE subjects.

## DataFlow
Always directed. Fields include source, target, protocol, authentication, encryption, data references, trust-boundary crossing, classification/sensitivity, CIA properties and custom properties.

## TrustBoundary
Domain object plus Canvas container. Supports parent-child nesting and many-to-many membership.

## Relationship
DataFlow is a dedicated first-class object. Other semantic relationships are domain-specific rather than collapsing everything into a generic graph edge.

## Threat
Contains source metadata: library item, rule, generated_by, confidence, severity, affected elements, status, evidence references, and `taxonomy_json` mappings (`[{scheme,key}]`) validated against `taxonomy_items` (STRIDE, CWE, CAPEC, OWASP, NIST, ISO, ATT&CK, Custom). Library instantiation and candidate acceptance copy candidate/library taxonomy when present; `PATCH /threats/{id}` can update status and/or taxonomy. Org admins may `POST /taxonomy` to add Custom entries and `POST /libraries` for organization-scoped library items. Project members with model write may `POST /libraries` with `project_id` for project-scoped items. `GET /libraries?project_id=` returns global + organization + that project's items only.

`taxonomy_items` ATT&CK rows carry `item_kind`, `parent_key`, `short_name`, `tactics_json`, and `revoked`. The singleton `attack_catalog` row records Enterprise spec version, source (`embedded` or `upload`), and counts. `threat_candidates.taxonomy_json` stores Analyze mappings before human review.

## ThreatScenario
A Threat may have many scenarios. Each scenario can create multiple Risks.

## Risk
Stores calculated likelihood/impact/score and optional input/final overrides, each with reason, actor and timestamp. Manual risks are allowed. Treatment history (`risk_treatments`) records strategy plus lifecycle status.

## Finding
Persistent unified operational view over security work. Threat/Risk/Control remain independent domain objects. Scanner SARIF import creates Findings (`source=sarif`) and Evidence; it does not create Threats. Optional unique component match (name or id) is stored on the evidence JSON as `element_id` / `element_name`. `fingerprint` deduplicates re-imports per organization+model.

## ModelComment
Async collaboration notes on a threat model (optional `related_type`/`related_id`). Not real-time co-editing. Activity feed merges comments with model-scoped audit events.

## Evidence
Text, URL, JSON, screenshot, PDF, log or file; stored metadata plus object-storage reference where applicable.
v1 create API accepts `note` / `url` / `json` / `file` / `log` with validated `related_type`+`related_id`, `http(s)` URLs, and optional `storage_ref` (path traversal rejected). Multipart upload (`POST /threat-models/{id}/evidence/upload`) stores bytes via the local storage backend and records checksum metadata; `GET /evidence/{id}/content` downloads the file. Notes, URLs, and files are first-class in the Workspace Evidence tab.

## Revision
Every meaningful save may be represented by a revision; named snapshots are explicit. Git-like branching is out of v1.

Revision Compare (`GET /threat-models/{id}/diff?from=&to=`) diffs two revision `snapshot_json` CanonicalModel payloads and returns structured added/removed/changed lists for elements, flows, boundaries, and domain summaries (threats, risks, candidates, controls, findings, remediations). Position/size layout drift is ignored. Revisions are written on architecture save, named snapshot creation (fresh workspace capture), and candidate review (accept/reject/suppress and bulk review). Candidate severity/assignee patches do not write a revision. Older architecture-only snapshots deserialize with empty domain arrays.

## Tenant ownership
Tenant-owned records contain organization_id. Repositories require tenant context.
