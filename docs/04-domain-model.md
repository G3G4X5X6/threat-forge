# Domain Model

## Core entities
Organization, User, Team, Role, Permission, Project, ThreatModel, Revision, Snapshot, ArchitectureElement, DataFlow, TrustBoundary, Relationship, Asset, Data, ThreatCandidate, Threat, ThreatScenario, Risk, RiskTreatment, Control, ControlImplementation, Verification, Evidence, Finding, RemediationTask, Reference, TaxonomyItem, Rule, RulePack, RuleVersion, ThreatLibraryItem, ControlPack, RiskModel, AnalysisRun, Job, AuditEvent, API Token, Integration.

## ThreatModel
Lifecycle status plus kit `profile` (`sdl`, `web-api`, `cloud`, `microservice`). Export and revision snapshots include `architecture_locked`. Snapshot restore writes that flag back, including unlocking a model that was locked after the snapshot, and requires `model.lock` when the live model is locked or the captured flag differs. A file or older revision without the field leaves the stored lock alone. File import does not change the lock. Export and revision snapshots include lifecycle `status`. Snapshot restore writes that status back, including a jump the transition graph would reject, and records a `transition` audit. It does not fire the publish analysis trigger. A file or older revision without `status` leaves the stored lifecycle alone. File import does not change it. Export and revision snapshots include `profile`, and restore or import writes that kit back, including a null name when the model had no kit. A file or older revision without the field leaves the stored kit alone. `analysis_policy_json` stores `{on_save, on_publish, schedule_hours}`; `GET` serializes it as `analysis_policy`. `PUT /threat-models/{id}/analysis-policy` requires `analysis.run`. Default is all automatic triggers off. Export and revision snapshots include `analysis_policy`, and restore or import writes it back, including a scheduled run when `schedule_hours` is set. A file or older revision without the field leaves the stored policy alone. Analyze context includes `model.project.name` loaded from the owning project; the name is not a column on the threat model.

## ArchitectureElement
Core structured fields: id, model_id, type, subtype, name, description, position, dimensions, tags, properties_json, timestamps.
Properties are extensible JSON; security-critical rule inputs should be normalized/stable (`internet_exposed`, `authentication.required`, `authorization.required`, `encryption.at_rest` / `encryption.enabled`, `public`, `privileged`, `host_network`, `csrf_protection`, `secure_cookies`, `mtls`, `mass_assignment`, `audit_logging`, `rate_limiting`). Canonical Analyze context also exposes `in_trust_boundary` from membership (`boundary_ids` non-empty). Protective flags `csrf_protection`, `secure_cookies`, `mtls`, and `authorization.required` default on so Analyze only fires when the model records them as absent.
`type` is a string: DFD stamps (`external_entity`, `process`, `application`, `api_endpoint`, `microservice`, `data_store`, `queue`) plus a kit-agnostic `text` annotation. Text elements display `name` on the canvas and are not data-flow or STRIDE subjects.

## DataFlow
Always directed. Fields include source, target, protocol, authentication, encryption, data references (`data_ids`), trust-boundary crossing, and custom properties. Classification and CIA (`confidentiality`, `integrity`, `availability`) are stored on flow properties and listed on technical-report flow lines when set. Analyze normalizes them onto `flow.classification`, `flow.confidentiality`, `flow.integrity`, `flow.availability`, and `flow.classified` (true when classification or confidentiality is confidential, restricted, secret, or high). An unencrypted classified flow is `core.disclosure-unencrypted-classified-flow` (high) and is excluded from the generic unencrypted-flow rule. A high-integrity flow that does not require authentication is `stride.tampering-unauthenticated-integrity`. A high-availability flow whose target is not internet exposed and has no rate limiting is `stride.dos-high-availability-unrated`; an internet-exposed target stays on `stride.dos-missing-rate-limit` only. Analyze uses `data_ids` as data carried on the flow: a reached component counts as handling restricted data when an incident flow references a confidential, restricted, secret, or high record, even if that record is not linked to the component itself.

## TrustBoundary
Domain object plus Canvas container. Supports parent-child nesting and many-to-many membership.

## Relationship
DataFlow is a dedicated first-class object. Other semantic relationships are domain-specific rather than collapsing everything into a generic graph edge.

## Threat
Contains source metadata: library item, rule, generated_by, confidence, severity, affected elements, status, evidence references, and `taxonomy_json` mappings (`[{scheme,key}]`) validated against `taxonomy_items` (STRIDE, CWE, CAPEC, OWASP, NIST, ISO, ATT&CK, Custom). Library instantiation and candidate acceptance copy candidate/library taxonomy when present; `PATCH /threats/{id}` can update status and/or taxonomy. Org admins may `POST /taxonomy` to add Custom entries and `POST /libraries` for organization-scoped library items. Project members with model write may `POST /libraries` with `project_id` for project-scoped items. `GET /libraries?project_id=` returns global + organization + that project's items only.

`taxonomy_items` ATT&CK rows carry `item_kind`, `parent_key`, `short_name`, `tactics_json`, and `revoked`. The singleton `attack_catalog` row records Enterprise spec version, source (`embedded` or `upload`), and counts. `threat_candidates.taxonomy_json` stores Analyze mappings before human review.

## ThreatScenario
A Threat may have many scenarios. Accept and library instantiation create the first one. `POST /threat-models/{id}/scenarios` adds another (`threat_id` must be on that model) and does not write a revision. Each scenario can create multiple Risks.

## Risk
Stores calculated likelihood/impact/score and optional input/final overrides, each with reason, actor and timestamp. Manual risks are allowed via `POST /threat-models/{id}/risks` and may attach to a scenario, a threat, or neither. A scenario attachment copies the parent threat when `threat_id` is omitted. Treatment history (`risk_treatments`) records strategy plus lifecycle status.

## Finding
Persistent unified operational view over security work. Threat/Risk/Control remain independent domain objects. Scanner SARIF import creates Findings (`source=sarif`) and Evidence; it does not create Threats. Optional unique component match (name or id) is stored on the evidence JSON as `element_id` / `element_name`. `fingerprint` deduplicates re-imports per organization+model.

## ModelComment
Async collaboration notes on a threat model (optional `related_type`/`related_id`). The pair uses the same types as evidence and the record must already exist on that model. Not real-time co-editing. Activity feed merges comments with model-scoped audit events. Canonical export and revision snapshots include comments under `security.comments`. Restore and import write that list back, and a comment that cites a record keeps the new id. An author who is not in this organization is replaced by the importing user.

## Evidence
Text, URL, JSON, screenshot, PDF, log or file; stored metadata plus object-storage reference where applicable.
v1 create API accepts `note` / `url` / `json` / `file` / `log` with validated `related_type`+`related_id`, `http(s)` URLs, and optional `storage_ref` (path traversal rejected). The related record must already exist on that threat model (`threat`, `scenario`, `risk`, `control` implementation, `finding`, `candidate`, or `remediation`). Multipart upload (`POST /threat-models/{id}/evidence/upload`) stores bytes via the local storage backend and records checksum metadata; `GET /evidence/{id}/content` downloads the file. Notes, URLs, and files are first-class in the Workspace Evidence tab. Revision compare lists portable evidence by title. File bytes stay in local storage and are not part of the compared snapshot.

## Reference
An external `http(s)` citation attached to a record that already exists on the model. `POST /threat-models/{id}/references` requires title, URL, and the same related types as evidence. A second citation of the same URL on the same record is rejected. `DELETE /references/{id}` removes it. Creating or deleting a reference is a routine audit event on resource `reference` and does not write a revision. Technical reports list title, URL, and related type.

## Revision
Every meaningful save may be represented by a revision; named snapshots are explicit. Git-like branching is out of v1.

Revision Compare (`GET /threat-models/{id}/diff?from=&to=`) diffs two revision `snapshot_json` CanonicalModel payloads and returns structured added/removed/changed lists for elements, flows, boundaries, assets, data objects, comments, references, rule exceptions, risk treatments, control verifications, evidence, and domain summaries (threats, risks, candidates, controls, findings, remediations). Opening a treatment or verification from that diff selects the parent risk or control (`open_id`), not the history row. Position/size layout drift is ignored. Revisions are written on architecture save, named snapshot creation (fresh workspace capture), and candidate review (accept/reject/suppress and bulk review). Each of those revisions stores the full `security` block, including empty collections. `POST /snapshots/{id}/restore` writes that block back, so threats, risks, findings, and the other security records return to the captured state. Candidate severity/assignee patches do not write a revision. Older architecture-only snapshots deserialize with empty domain arrays and without `security`, and restoring one does not erase security records added later.

## Tenant ownership
Tenant-owned records contain organization_id. Repositories require tenant context.
