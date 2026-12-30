# HTTP API

The HTTP API is under `/api/v1`. That path is the API prefix, not a product version label.

OpenAPI is generated from utoipa and served at `/api/v1/openapi.json`. It is the HTTP contract.

## Authorization

Every endpoint checks authentication, organization membership, permission, and object-level access.

## Resource groups

The API covers authentication, organizations, teams, users, roles, permissions, projects, threat models, revisions, snapshots, architecture, candidates, threats, scenarios, risks, controls, evidence, findings, remediation, reports, jobs, rules, libraries, and audit.

Authentication is email and password, plus an optional TOTP second factor. When the account has a confirmed factor, login returns a challenge instead of a session. The challenge is answered with a 6-digit code or a single-use recovery code.

Teams are an organization roster. A team is not an authorization scope.

## Patterns worth knowing

- Candidate review: accept, reject, suppress, severity and assignee edits, and bulk review of up to 100 ids.
- Rule exceptions skip new candidates for one rule on later Analyze runs.
- Risk scoring payloads carry `scoring_method`, `breakdown`, and `level`.
- `GET /threat-models/{id}/release-gate` returns the release decision.
- Import stores a draft until commit.
- SARIF finding import creates findings and evidence, not threats.

## SSE

Progress and presence use server-sent events. Examples:

- `/api/v1/jobs/{id}/events`
- `/api/v1/analysis-runs/{id}/events`
- collaboration presence events for a threat model

Polling remains a fallback for jobs.

## Jobs

Analysis, import, export, and report generation run as persistent jobs so they do not block HTTP requests. Job states include pending, queued, running, succeeded, failed, and canceled. Cancel and retry are supported.

Workspace Analyze can start a job and listen for events. The API still defaults to waiting for a synchronous response, which CLI and tests use.
