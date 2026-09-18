# API Specification

## Version
`/api/v1`

## Resource groups
Auth, Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions (`GET /threat-models/{id}/diff` includes controls, findings, and remediations), Snapshots, Architecture Elements, Data Flows, Boundaries, Threats, Candidates (`GET /candidates` org inbox of `status=candidate` rows; per-model `GET /threat-models/{id}/candidates` unchanged; `PATCH /candidates/{id}` updates severity/assignee while pending; `POST /candidates/bulk` accept/reject/suppress up to 100 ids), Risks (`POST /risks/{id}/treat`; `PATCH /risks/{id}/status`; `GET /risks/{id}/treatments`), Controls (`PATCH /controls/{id}` status/owner; `GET`/`POST /controls/{id}/threats`; `GET /control-catalog` includes objective, implementation guidance, verification procedure, and evidence requirements), Evidence, Findings (`POST /threat-models/{id}/findings/import` SARIF 2.1 → Finding+Evidence, no Threat; ModelWrite; 8MiB; max 500 results; fingerprint skip), Remediation Tasks, Libraries, Rule Packs, Analysis Runs, Analysis Policy (`PUT /threat-models/{id}/analysis-policy`), ATT&CK (`GET/POST /attack-catalog`, `GET /threat-models/{id}/attack-coverage`, `GET /threat-models/{id}/attack-navigator`), Jobs, Reports (technical Markdown/HTML cites control owner, notes, catalog evidence requirements, and control-linked evidence), Imports/Exports (`POST /threat-models/{id}/import` creates a reviewable draft from YAML/JSON, Markdown fenced canonical, or HTML `<pre>`/`<code>`; PDF is deferred; `GET`/`DELETE /import-draft` and `POST /import-draft/commit` review or apply it), Diagram (`GET /threat-models/{id}/diagram`), Audit, API Tokens.

## Patterns
GET list/detail; POST create/action; PATCH update; DELETE only where semantically safe. State transitions use explicit action endpoints where ambiguity exists.

## SSE
Examples:
- `/api/v1/jobs/{id}/events`
- `/api/v1/analysis-runs/{id}/events`

## Authorization
Every endpoint checks authentication, organization membership, permission and object-level access.

## OpenAPI
Generated from utoipa and served at `/api/v1/openapi.json`; it is the HTTP contract. The React app currently uses a hand-maintained TypeScript client (`web/src/api.ts`) kept aligned with that contract. Generating a TS client from OpenAPI remains the intended long-term boundary and is not required for v1 correctness.
