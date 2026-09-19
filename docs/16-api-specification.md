# API Specification

## Version
`/api/v1`

## Resource groups
Auth, Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions (`GET /threat-models/{id}/diff` includes assets, data objects, comments, references, rule exceptions, treatments, verifications, evidence, controls, findings, and remediations), Snapshots, Architecture Elements, Data Flows, Boundaries, Threats, Candidates (`GET /candidates` org inbox of `status=candidate` rows, including `assignee`, optional exact `assignee` query; per-model `GET /threat-models/{id}/candidates` unchanged; `PATCH /candidates/{id}` updates severity/assignee while pending; `POST /candidates/bulk` accept/reject/suppress up to 100 ids), Scenarios (`POST /threat-models/{id}/scenarios` adds a scenario to a threat on that model; `PATCH /scenarios/{id}`), Rule exceptions (`GET`/`POST /threat-models/{id}/rule-exceptions` records a reason so Analyze skips that rule until `DELETE /rule-exceptions/{id}` or `expires_at` passes), Model members (`GET`/`POST /threat-models/{id}/members` and `DELETE /threat-models/{id}/members/{user_id}` grant a role on one model; grant/revoke need project admin), Model audit (`GET /threat-models/{id}/audit` lists events for that model; `GET /audit-events` stays organization-wide), Risks (`POST /threat-models/{id}/risks` records a scored risk, optional scenario/threat; `POST /risks/{id}/treat`; `PATCH /risks/{id}/status`; `GET /risks/{id}/treatments, GET /controls/{id}/verifications`), Controls (`GET /controls` org inbox of implementations whose status is not `verified` or `not_applicable`; `PATCH /controls/{id}` status/owner; `GET`/`POST /controls/{id}/threats`; `GET /control-catalog` includes objective, implementation guidance, verification procedure, and evidence requirements), Evidence, References (`GET`/`POST /threat-models/{id}/references` cites an `http(s)` URL on a record that already exists on that model; `DELETE /references/{id}`), Findings (`POST /threat-models/{id}/findings/import` SARIF 2.1 → Finding+Evidence, no Threat; ModelWrite; 8MiB; max 500 results; fingerprint skip), Remediation Tasks, Libraries, Rule Packs, Analysis Runs, Analysis Policy (`PUT /threat-models/{id}/analysis-policy`), ATT&CK (`GET/POST /attack-catalog`, `GET /threat-models/{id}/attack-coverage`, `GET /threat-models/{id}/attack-navigator`), Jobs, Reports (technical Markdown/HTML cites control owner, notes, catalog evidence requirements, and control-linked evidence), Imports/Exports (`GET /threat-models/{id}/export?format=markdown|html` wraps canonical YAML for re-import; `format=pdf` is deferred; `POST /threat-models/{id}/import` creates a reviewable draft from YAML/JSON, Markdown fenced canonical, or HTML `<pre>`/`<code>`; PDF is deferred; `GET`/`DELETE /import-draft` and `POST /import-draft/commit` review or apply it), Diagram (`GET /threat-models/{id}/diagram`), Audit, API Tokens.

## Patterns
GET list/detail; POST create/action; PATCH update; DELETE only where semantically safe. State transitions use explicit action endpoints where ambiguity exists.

## SSE
Examples:
- `/api/v1/jobs/{id}/events`
- `/api/v1/analysis-runs/{id}/events`
- `/api/v1/analysis-runs/{id}/results`

## Authorization
Every endpoint checks authentication, organization membership, permission and object-level access.

## OpenAPI
Generated from utoipa and served at `/api/v1/openapi.json`; it is the HTTP contract. The React app currently uses a hand-maintained TypeScript client (`web/src/api.ts`) kept aligned with that contract. Generating a TS client from OpenAPI remains the intended long-term boundary and is not required for v1 correctness.
