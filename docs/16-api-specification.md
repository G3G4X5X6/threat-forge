# API Specification

## Version
`/api/v1`

## Resource groups
Auth, Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions, Snapshots, Architecture Elements, Data Flows, Boundaries, Threats, Candidates (`GET /candidates` org inbox of `status=candidate` rows; per-model `GET /threat-models/{id}/candidates` unchanged), Risks, Controls, Evidence, Findings, Remediation Tasks, Libraries, Rule Packs, Analysis Runs, Jobs, Reports, Imports/Exports, Diagram (`GET /threat-models/{id}/diagram`), Audit, API Tokens.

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
