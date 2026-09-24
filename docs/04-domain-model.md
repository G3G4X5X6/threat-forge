# Domain Model

## Core entities
Organization, User, Team, Role, Permission, Project, ThreatModel, Revision, Snapshot, ArchitectureElement, DataFlow, TrustBoundary, Asset, Data, ThreatCandidate, Threat, ThreatScenario, Risk, RiskTreatment, Control, ControlImplementation, Verification, Evidence, Finding, RemediationTask, Reference, TaxonomyItem, Rule, RulePack, RuleVersion, ThreatLibraryItem, ControlPack, RiskModel, AnalysisRun, Job, AuditEvent, API Token. Integration is planned and has no table yet.

## Team
An organization-scoped roster of users, managed with `GET`/`POST /teams`, `GET`/`POST /teams/{id}/members`, and `DELETE /teams/{id}/members/{user_id}`. Teams exist to group people for organization and reporting.

**A team is not an authorization scope.** The authorization model in Permission and Audit names exactly three permission sources -- the caller's organization role, a project membership override, and a model membership override -- and no resource is team-scoped: `projects` and `threat_models` carry no team link. A role held "at a team" would therefore have nothing to bound. Nor would it add anything: every user already holds an organization role through `users.role_id`, so a second organization-wide role source would make precedence ambiguous (what does a team granting `admin` to a `viewer` mean?) and would silently widen access for existing members. Assignment is likewise deliberately a free-text owner or team label rather than a foreign key, so it does not depend on this table either.

`team_members` is consequently just `(team_id, user_id)`. Adding a member requires `admin.*`, the member must already belong to the caller's organization (the `users` foreign key alone would accept any tenant, and the roster is readable back), re-adding is idempotent, and grant/revoke are audited as `team_member` events. `tests/v1.rs` re-checks a viewer's permissions after they join a team, so wiring team membership into authorization cannot happen without a deliberate change to this design.

## ThreatModel
Lifecycle status plus kit `profile` (`sdl`, `web-api`, `cloud`, `microservice`). `approved_by`/`approved_at` record who approved the model and when: the `in_review -> approved` transition requires `model.approve` rather than the `model.write` every member holds, so the drafter cannot approve their own model, and the decision is a recorded fact rather than something inferred from the audit log.

`GET /threat-models/{id}/remodel-signals` (`model.read`) compares the workspace against the revision the last successful analysis read and reports what changed: a new internet-facing entry point, newly recorded sensitive data or a credential/key/privilege asset, a new third-party dependency, a change to an element's authentication or authorization input, or architecture changes generally. It is advisory -- nothing is blocked -- and it reports nothing when no analysis has run yet, because there is no baseline to drift from.Export and revision snapshots include `architecture_locked`. Snapshot restore writes that flag back, including unlocking a model that was locked after the snapshot, and requires `model.lock` when the live model is locked or the captured flag differs. A file or older revision without the field leaves the stored lock alone. File import does not change the lock. Export and revision snapshots include lifecycle `status`. Snapshot restore writes that status back, including a jump the transition graph would reject, and records a `transition` audit. It does not fire the publish analysis trigger. A file or older revision without `status` leaves the stored lifecycle alone. File import does not change it. Export and revision snapshots include `profile`, and restore or import writes that kit back, including a null name when the model had no kit. A file or older revision without the field leaves the stored kit alone. `analysis_policy_json` stores `{on_save, on_publish, schedule_hours}`; `GET` serializes it as `analysis_policy`. `PUT /threat-models/{id}/analysis-policy` requires `analysis.run`. Default is all automatic triggers off. Export and revision snapshots include `analysis_policy`, and restore or import writes it back, including a scheduled run when `schedule_hours` is set. A file or older revision without the field leaves the stored policy alone. Analyze context includes `model.project.name` loaded from the owning project; the name is not a column on the threat model.

## ArchitectureElement
Core structured fields: id, model_id, type, subtype, name, description, position, dimensions, tags, properties_json, timestamps.
Properties are extensible JSON; security-critical rule inputs should be normalized/stable (`internet_exposed`, `authentication.required`, `authorization.required`, `encryption.at_rest` / `encryption.enabled`, `public`, `privileged`, `host_network`, `csrf_protection`, `secure_cookies`, `mtls`, `mass_assignment`, `audit_logging`, `rate_limiting`). Canonical Analyze context also exposes `in_trust_boundary` from membership (`boundary_ids` non-empty). Protective flags `csrf_protection`, `secure_cookies`, `mtls`, and `authorization.required` default on so Analyze only fires when the model records them as absent.
`type` is a string: DFD stamps (`external_entity`, `process`, `application`, `api_endpoint`, `microservice`, `data_store`, `queue`) plus a kit-agnostic `text` annotation. Text elements display `name` on the canvas and are not data-flow or STRIDE subjects.

## DataFlow
Always directed. Fields include source, target, protocol, authentication, encryption, data references (`data_ids`), trust-boundary crossing, and custom properties. Classification and CIA (`confidentiality`, `integrity`, `availability`) are stored on flow properties and listed on technical-report flow lines when set. Analyze normalizes them onto `flow.classification`, `flow.confidentiality`, `flow.integrity`, `flow.availability`, and `flow.classified` (true when classification or confidentiality is confidential, restricted, secret, or high). An unencrypted classified flow is `core.disclosure-unencrypted-classified-flow` (high) and is excluded from the generic unencrypted-flow rule. A high-integrity flow that does not require authentication is `stride.tampering-unauthenticated-integrity`. A high-availability flow whose target is not internet exposed and has no rate limiting is `stride.dos-high-availability-unrated`; an internet-exposed target stays on `stride.dos-missing-rate-limit` only. Analyze uses `data_ids` as data carried on the flow: a reached component counts as handling restricted data when an incident flow references a confidential, restricted, secret, or high record, even if that record is not linked to the component itself.

## TrustBoundary
Domain object plus Canvas container. Supports parent-child nesting and many-to-many membership.

## Relationship
DataFlow is a dedicated first-class object. Other semantic relationships are domain-specific rather than collapsing everything into a generic graph edge, and there is deliberately no generic edge table.

## Threat
Contains source metadata: library item, rule, generated_by, confidence, severity, affected elements, status, evidence references, and `taxonomy_json` mappings (`[{scheme,key}]`) validated against `taxonomy_items` (STRIDE, CWE, CAPEC, OWASP, NIST, ISO, ATT&CK, Custom). A threat originates from a rule candidate, a threat library item, or the analyst's own review; the last case stores `generated_by=manual` with no candidate and no library (see Threat Engine). Library instantiation and candidate acceptance copy candidate/library taxonomy when present; `PATCH /threats/{id}` can update status and/or taxonomy. Org admins may `POST /taxonomy` to add Custom entries and `POST /libraries` for organization-scoped library items. Project members with model write may `POST /libraries` with `project_id` for project-scoped items. `GET /libraries?project_id=` returns global + organization + that project's items only.

`taxonomy_items` ATT&CK rows carry `item_kind`, `parent_key`, `short_name`, `tactics_json`, and `revoked`. The singleton `attack_catalog` row records Enterprise spec version, source (`embedded` or `upload`), and counts. `threat_candidates.taxonomy_json` stores Analyze mappings before human review.

## SecurityRequirement
The testable statement a threat is owed: `Threat -> Security Requirement -> Control -> Verification`. A control is an implementation choice and a remediation task is a work item; neither says what must be true, which is the link the modeling flow was missing.

Fields: `code` (`SR-###`, unique per model), `title`, `statement`, `rationale`, `status` (`draft`, `approved`, `implemented`, `verified`, `waived`), `priority` (`low`, `medium`, `high`, `critical`), `threat_id`, `control_implementation_id`, `element_ids_json` (the design the requirement constrains), `verification_method` (`code_review`, `unit_test`, `security_test`, `sast`, `dast`, `pen_test`, `manual`), `verification_procedure`, `verified_by`, `verified_at`.

`POST /threat-models/{id}/security-requirements` (`model.write`) takes the next `SR-###` in the model's series inside the insert's transaction, so two requirements created at once cannot share a code. Threat, control and element links must be on that model. `PATCH`/`DELETE /security-requirements/{id}` update and remove; status, priority and verification method are validated against their vocabularies, and an unknown value is refused rather than stored.

`POST /security-requirements/{id}/verify` (`requirement.verify`) records `pass`/`partial`/`fail` with an optional method and procedure: `pass` sets `verified` and requires evidence linked to the requirement (`related_type='requirement'`), the same rule a control verification already applies, so a verification claim always has something behind it. `partial` records `implemented` and `fail` returns the requirement to `draft`; the actor and timestamp land in `verified_by`/`verified_at`.

Accepting a threat candidate writes a draft requirement beside the control implementation the rule recommends, so the threat has something testable to answer. `GET /threat-models/{id}/requirements-coverage` derives the chain from the rows that exist -- the requirement's own links plus the control's verifications and evidence -- and marks a requirement `unsatisfied` when no control is linked or none of them has passed verification. The export and revision snapshots carry the collection under `security.requirements`, and restoring one writes it back with links to records that are in the file; an older snapshot without the collection leaves stored requirements alone.

## Asset
An inventory object on a model: `id`, `model_id`, `name`, `description`, `classification`, `asset_class`, `confidentiality`/`integrity`/`availability`, `properties_json` (including `element_ids`, the architecture the asset is linked to), `created_at`, `updated_at`.

`asset_class` is one of `data`, `service`, `credential`, `privilege`, `key`, `infrastructure`, `third_party`, and the three CIA axes are `low`/`medium`/`high`; an unknown value is refused rather than stored. The classes exist because the modelling flow's asset-identification step distinguishes them: a credential is not merely readable data, it is a key, and a privilege is not a credential (`docs/03`). Data objects carry the same class and CIA columns alongside `classification` and `sensitivity`.

Analyze exposes these to rules as derived scalars (`docs/11`): a `credential`, `key`, or `privilege` class or a `high` CIA expectation counts toward `handles_restricted_data`, and each element reports `holds_credential`, `holds_privilege`, and `asset_classes`.

## ThreatScenarioA Threat may have many scenarios. Accept and library instantiation create the first one. `POST /threat-models/{id}/scenarios` adds another (`threat_id` must be on that model) and does not write a revision. Each scenario can create multiple Risks.

## Risk
Stores calculated likelihood/impact/score and optional input/final overrides, each with reason, actor and timestamp. Manual risks are allowed via `POST /threat-models/{id}/risks` and may attach to a scenario, a threat, or neither. A scenario attachment copies the parent threat when `threat_id` is omitted. Treatment history (`risk_treatments`) records strategy plus lifecycle status. A treatment does not name a control: the mitigating controls of a risk are derived through the threat it came from (`control_implementations.threat_id` plus any `threat_controls` link), which is the relationship the platform already models (see Risk Engine, Treatment coverage).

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

## Record lifecycle
Core records are created, updated, and removed. Where a record has dependents, removal is refused rather than cascaded, so a delete can never silently take another security conclusion with it.

- `DELETE /threats/{id}` — refused (`409`) while a risk, finding, or control implementation still references the threat; the error names each count. Its scenarios and control links cascade.
- `DELETE /scenarios/{id}` — refused while a risk still references the scenario. A risk may attach to a scenario, a threat, or neither, so the analyst decides whether the risk survives rather than having the link dropped.
- `DELETE /risks/{id}` — allowed. Treatment history describes only that risk and goes with it; `findings.risk_id` is cleared so the finding outlives the risk it came from.
- `DELETE /controls/{id}` — allowed. Verification history and threat links describe only that implementation and go with it.
- `DELETE /findings/{id}` — allowed. Remediation tasks are finding-backed and are removed with it.
- `DELETE /remediation/{id}` — allowed; tasks are leaves.
- `DELETE /evidence/{id}` — allowed, **except** when the row is the last evidence behind a `pass` verification on a control whose catalog requires evidence (`409`, naming the control). File evidence also removes its bytes and the `storage_objects` row, so no orphan is left behind.

Every removal requires `model.write` on the owning model, resolves the record through tenant context first (`404` for another organization's id), and writes an immutable `delete` audit event naming the model and the record. Removals do not write a revision, matching reference, comment, asset, and data removal: a revision captures the workspace on architecture save, named snapshot, and candidate review, so a removal appears in the next revision that is written.

## Tenant ownership
Tenant-owned records contain organization_id. Repositories require tenant context.
