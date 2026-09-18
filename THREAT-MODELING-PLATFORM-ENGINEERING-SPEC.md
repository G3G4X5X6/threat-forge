# Threat Modeling Platform — Compressed Engineering Specification

> Version: v1 baseline | Backend: Rust | Database: SQLite | Deployment: Single Binary



---

# SOURCE: `AGENTS.md`

# AGENTS.md — Threat Modeling Platform

## Mission
Build a professional Security Engineering IDE for SDL, Web/API, Cloud-Native and Microservice threat modeling.

## Non-negotiable architecture
- Backend: Rust, Axum, Tokio, SQLx.
- Database: SQLite only for v1.
- Deployment: single Rust binary; frontend assets embedded in the binary.
- No PostgreSQL, Redis, RabbitMQ, Kafka, Celery, or required external middleware in v1.
- Default storage: local filesystem; storage abstraction may support S3-compatible backends.
- Frontend: React + TypeScript + Vite, React Router, TanStack Query, Zustand, Radix UI, XYFlow/React Flow.
- API: REST `/api/v1` + SSE.
- OpenAPI is generated from Rust/utoipa and is the API contract.
- CLI and HTTP API must share application/domain services.
- Threat Model is the canonical domain model; Canvas is only a view/projection.
- Threat, Threat Scenario, Risk and Control are separate concepts.
- Rules create Threat Candidates; human review creates/accepts formal Threats.
- Evidence must support every security conclusion where applicable. Never invent evidence.

## Security rules
- Every tenant-owned query must carry organization/tenant context.
- Never expose repository methods that can fetch tenant-owned records by ID without tenant context.
- Use Argon2id for passwords.
- API tokens are stored only as hashes.
- Secrets are never stored as plaintext; use references.
- Validate uploads, paths, URLs and plugin capabilities.
- Plugins default to no network/filesystem/process/database access.
- Authorization is checked at object level, not only route level.
- Audit security-sensitive actions as immutable events.

## Coding workflow
1. Read this file and relevant docs before coding.
2. Inspect existing code before introducing abstractions.
3. Update domain model/schema/migrations/API/docs together when contracts change.
4. Implement tests with each feature.
5. Run formatting, lint, type checks, unit/integration/E2E/rule tests as applicable.
6. Review diff for tenant isolation and security regressions.
7. Update documentation and examples.
8. Do not silently expand scope.

## Quality gates
Backend: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`.
Frontend: lint, typecheck, test, build.
Rules: positive, negative and regression tests.
Database: migration and integrity tests.
API: OpenAPI generation/check plus integration tests.

## v1 exclusions
AI Agent, code-to-threat-model generation, real-time collaborative editing, automatic attack-path reasoning, real Jira/GitLab integrations, mandatory MFA, cloud discovery and automated exploit validation.

## Documentation
Documentation is code. Keep `docs/`, `schemas/`, `rules/`, migrations, API contract and examples synchronized.


---

# SOURCE: `README.md`

# Threat Modeling Platform

专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。

## Core flow
Threat Model → Architecture → Analysis Run → Rule Engine → Threat Candidate → Human Review → Threat → Threat Scenario → Risk → Treatment → Control → Verification.

## Runtime
A single Rust binary embeds the React frontend and runs HTTP, SSE, domain engines and persistent SQLite-backed jobs.

```bash
./threat-modeling server
```

## v1 stack
Rust + Axum + Tokio + SQLx + SQLite + React/TypeScript/Vite + XYFlow + utoipa + SSE.

## Repository layout
- `docs/`: compressed engineering specification.
- `schemas/`: canonical JSON Schema and API/domain schemas.
- `rules/`: YAML/CEL rule packs and tests.
- `templates/`: report and model templates.
- `examples/`: sample threat models/rules.
- `migrations/`: SQLx migrations.
- `AGENTS.md`: Coding Agent rules.


---

# SOURCE: `docs/00-product-overview.md`

# Product Overview

## Positioning
Threat Modeling Platform is a professional Security Engineering IDE inspired by the usability and structured modeling approach of IriusRisk, focused on SDL, Web/API and Cloud-Native/Microservice scenarios.

Primary user: security engineer. Secondary users: developers, architects and red teams.

## Principles
1. Structured model first.
2. Canvas is a projection, never the source of truth.
3. Evidence-driven analysis.
4. Deterministic rules first; AI deferred.
5. Threat and Risk are distinct.
6. Single binary and SQLite first.
7. Explainability and auditability are first-class.
8. High information density and engineer-first UX.

## Main lifecycle
Organization → Project → Threat Model → Architecture → Validate → Analyze → Review Candidates → Threat Scenarios → Risk → Treatment → Controls → Verification → Report.

## Lifecycle states
Threat Model: Draft → In Review → Approved → Published → Archived.
Threat Candidate: Candidate → Accepted/Rejected/Suppressed.
Risk: Open → In Review → Treatment Planned → Mitigated → Verified, plus Accepted/False Positive/Rejected/Deferred.
Control implementation: Not Implemented → Partially Implemented → Implemented → Verified / Not Applicable.


---

# SOURCE: `docs/01-requirements.md`

# Requirements

## Functional
- Multi-tenant Organizations, Teams, Users, fixed+custom Roles and permission-based RBAC.
- Project-level permission overrides.
- Email/password authentication with OIDC reserved.
- Scoped API tokens.
- Projects and multiple Threat Models per Project.
- Threat Model templates and Profiles.
- Revision, named Snapshot, Diff, Compare, Restore and Audit.
- Architecture elements: External Entity, Process, Service, Microservice, Application, Data Store, Queue, API Endpoint, Asset, Data.
- One-way Data Flows; bidirectional communication is represented by two flows.
- Nested Trust Boundaries with membership.
- Independent Threat, Threat Scenario, Risk, Control, Evidence and Finding.
- Finding-backed remediation tasks.
- Threat/Control libraries at Global, Organization and Project levels.
- Rule packs and control packs with immutable versions.
- Taxonomy mappings: STRIDE, CWE, CAPEC, OWASP, ATT&CK Enterprise catalog, NIST, ISO, Custom.
- Deterministic Threat Engine with Built-in + YAML/CEL + plugin extension.
- Validation Engine separate from Threat Rules.
- Analysis Run history.
- Risk model: default 5×5, configurable and multiple models.
- Risk override with original calculated values preserved.
- Control verification and implementation evidence.
- Import/export, technical/executive reports, dashboard, CLI, REST and SSE.
- Persistent SQLite-backed job system.
- Local storage with S3-compatible abstraction.
- Backup/restore.


---

# SOURCE: `docs/02-user-stories.md`

# User Stories

## Security Engineer
- Create a project and threat model from a profile.
- Model architecture with components, flows, assets, data and boundaries.
- Run validation and deterministic threat analysis.
- Review candidates with evidence and explanations.
- Adjust risk using controlled overrides.
- Map threats to controls and verify implementations.
- Track findings and remediation.
- Compare revisions and produce technical/executive reports.

## Architect/Developer
- Collaborate through comments/activity and controlled model lock.
- Inspect why a threat was generated.
- Export/import canonical JSON/YAML.

## Administrator
- Manage organizations, teams, roles, permissions, libraries, rule packs, control packs and retention policies.

## Rule author
- Author YAML/CEL rules.
- Run positive/negative/regression tests.
- Simulate rules without mutating the model.
- Publish immutable rule-pack versions.


---

# SOURCE: `docs/03-methodology.md`

# Threat Modeling Methodology

## v1 methods
STRIDE is the default method and is represented through the generic taxonomy/library/rule system. Additional packs cover Core, Web, API, Cloud, Container and Microservice security. Cloud Analyze adds encryption-at-rest, exposed queues, and zone membership; Container Analyze adds host-network workloads. Web Analyze adds CSRF and insecure cookies; API Analyze adds missing authorization after authentication; Microservice Analyze adds missing mTLS in addition to unauthenticated mesh spoofing. Public stores and privileged processes remain STRIDE rules so every kit that loads stride can flag them once.

## STRIDE
- Spoofing
- Tampering
- Repudiation
- Information Disclosure
- Denial of Service
- Elevation of Privilege

STRIDE rules are element-aware rather than one-size-fits-all.

## Generic taxonomy
Threats and controls can map to CWE, CAPEC, OWASP, ATT&CK, NIST, ISO and Custom taxonomy items.

## Analysis philosophy
Rules identify candidates. Candidates retain rule ID, rule version, confidence, evidence and affected elements. Human review determines formal Threat status. Threat severity is separate from Risk score.


---

# SOURCE: `docs/04-domain-model.md`

# Domain Model

## Core entities
Organization, User, Team, Role, Permission, Project, ThreatModel, Revision, Snapshot, ArchitectureElement, DataFlow, TrustBoundary, Relationship, Asset, Data, ThreatCandidate, Threat, ThreatScenario, Risk, RiskTreatment, Control, ControlImplementation, Verification, Evidence, Finding, RemediationTask, Reference, TaxonomyItem, Rule, RulePack, RuleVersion, ThreatLibraryItem, ControlPack, RiskModel, AnalysisRun, Job, AuditEvent, API Token, Integration.

## ArchitectureElement
Core structured fields: id, model_id, type, subtype, name, description, position, dimensions, tags, properties_json, timestamps.
Properties are extensible JSON; security-critical rule inputs should be normalized/stable.

## DataFlow
Always directed. Fields include source, target, protocol, authentication, encryption, data references, trust-boundary crossing, classification/sensitivity, CIA properties and custom properties.

## TrustBoundary
Domain object plus Canvas container. Supports parent-child nesting and many-to-many membership.

## Relationship
DataFlow is a dedicated first-class object. Other semantic relationships are domain-specific rather than collapsing everything into a generic graph edge.

## Threat
Contains source metadata: library item, rule, generated_by, confidence, severity, affected elements, status, evidence references.

## ThreatScenario
A Threat may have many scenarios. Each scenario can create multiple Risks.

## Risk
Stores calculated likelihood/impact/score and optional input/final overrides, each with reason, actor and timestamp. Manual risks are allowed.

## Finding
Persistent unified operational view over security work. Threat/Risk/Control remain independent domain objects. SARIF import creates Findings (`source=sarif`) and Evidence; it does not create Threats.

## Evidence
Text, URL, JSON, screenshot, PDF, log or file; stored metadata plus object-storage reference where applicable.

## Revision
Every meaningful save may be represented by a revision; named snapshots are explicit. Git-like branching is out of v1.

## Tenant ownership
Tenant-owned records contain organization_id. Repositories require tenant context.


---

# SOURCE: `docs/05-system-architecture.md`

# System Architecture

```text
React/Vite + XYFlow
        │ REST + SSE
        ▼
Rust Axum
 ├─ Auth / RBAC
 ├─ Application Services
 ├─ Domain
 ├─ Threat Engine
 ├─ Rule Engine
 ├─ Risk Engine
 ├─ Validation
 ├─ Report
 ├─ Import/Export
 ├─ Plugin Runtime
 └─ Job Manager
        │
        ├─ SQLite (WAL/FTS5/JSON)
        └─ Storage Backend (Local default / S3 compatible)
```

## Single binary
Frontend static assets are embedded into the Rust executable. Built-in rules, templates and libraries can also be embedded. External plugins/data are optional.

## Runtime
Tokio runs HTTP and worker pools. SQLite-backed jobs use transactional claiming/leases. No Redis or other middleware is required.

## Layers
Presentation → Application → Domain → Infrastructure. Domain code must not depend on Axum or UI.

## Concurrency
SQLite WAL, short transactions, bounded worker concurrency and job leases. Avoid long write transactions.


---

# SOURCE: `docs/06-database-design.md`

# SQLite Database Design

## Principles
- SQLite is the only v1 database.
- Enable WAL, foreign keys and appropriate busy timeout.
- Use SQLx migrations.
- Keep business-critical fields relational; use JSON only for extensibility.
- Use indexes on organization_id, project_id, model_id, status, severity, created_at and foreign keys.
- Use FTS5 for library/search use cases.

## Important tables
organizations
users
teams
roles
permissions
role_permissions
team_members
project_members
projects
threat_models
threat_model_members
model_revisions
model_snapshots
architecture_elements
data_flows
trust_boundaries
boundary_memberships
assets
data_objects
relationships
threat_candidates
threats
threat_scenarios
risks
risk_treatments
controls
control_implementations
verifications
evidence
findings
remediation_tasks
references
taxonomy_items
threat_library_items
control_packs
rule_packs
rule_versions
analysis_runs
analysis_results
rule_exceptions
jobs
api_tokens
audit_events
integrations
storage_objects

## SQLite-specific
Use `BEGIN IMMEDIATE` for safe job claiming where needed. Never depend on PostgreSQL-only features. Tenant authorization is enforced by application/repository predicates rather than RLS.


---

# SOURCE: `docs/07-frontend-design.md`

# Frontend Design

## Stack
React + TypeScript + Vite; React Router; TanStack Query; Zustand; Radix UI; XYFlow/React Flow.

## Main areas
- Organization switcher
- Project Dashboard
- Threat Models
- Architecture Canvas
- Threat Review Queue
- Threat Management
- Risk Management
- Control Management
- Findings Center
- Remediation
- Libraries
- Rule Packs
- Analysis Runs
- Reports
- Administration
- Audit

## Canvas
- Node/edge model is projected from domain state.
- Nested boundary groups.
- Minimap.
- Auto-layout.
- Properties panel plus inline editing.
- Multi-select/bulk edit.
- Tool modes.
- Command Palette.
- Keyboard shortcuts.
- Threat overlay and risk heatmap.
- One-way flow creation wizard.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views.


---

# SOURCE: `docs/08-backend-design.md`

# Backend Design

## Rust crates/modules
Suggested workspace:
- `app`
- `api`
- `auth`
- `domain`
- `application`
- `infrastructure`
- `db`
- `threat-engine`
- `rule-engine`
- `risk-engine`
- `validation-engine`
- `report-engine`
- `import-export`
- `job-system`
- `plugin-runtime`
- `cli`

Keep domain entities and application services framework-independent.

## Axum
REST resources under `/api/v1`. SSE endpoints for jobs/analysis/report progress.

## Error contract
```json
{"error":{"code":"THREAT_MODEL_LOCKED","message":"Threat model architecture is locked","details":{},"request_id":"..."}}
```

## API contract
utoipa generates OpenAPI from Rust definitions. TypeScript client is generated from OpenAPI. No ad-hoc frontend fetch contracts.


---

# SOURCE: `docs/09-threat-engine.md`

# Threat Engine

## Pipeline
Model Revision → Validation → Analysis Run → Rule Context → Rule Evaluation → Candidate Fingerprint → Candidate Store → Human Review → Threat.

## Candidate metadata
rule_id, rule_version, rule_pack_version, source, generated_by, confidence, severity, affected_element_ids, evidence, recommendations, fingerprint.

## Deduplication
Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while all rule sources/evidence remain traceable.

## Explainability
For every candidate expose rule, scope, evaluated conditions, actual values, traversal, evidence and recommendation.

## Review
Accept, reject, suppress, **severity and assignee edits** (`PATCH /candidates/{id}`), and **bulk review** (`POST /candidates/bulk`, max 100 ids). Suppression and rejection still require a reason. Bulk validates every id in the tenant first, then applies. Severity is `info|low|medium|high|critical`; accept materializes the patched severity onto the Threat. Assignee is a free-text owner/team label, not a user-id foreign key.

## Threat library
Global System Library + Organization Library + Project Custom Library.


---

# SOURCE: `docs/10-risk-engine.md`

# Risk Engine

## Default
5×5 Likelihood × Impact.

## Extensibility
Multiple risk models are supported. v1 provides default 5×5 plus configurable model definitions.

## Risk record
calculated_likelihood
calculated_impact
calculated_score
override_likelihood
override_impact
override_score
final_score
override_reason
overridden_by
overridden_at

Original calculated values are immutable history.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are advanced with `PATCH /risks/{id}/status`; `GET /risks/{id}/treatments` is the history. Statuses: Open, In Review, Treatment Planned, Mitigated, Verified, Accepted, False Positive, Rejected, Deferred.

## Matrix
Interactive 5×5 UI with live calculated/final score.


---

# SOURCE: `docs/11-rule-engine.md`

# Rule Engine

## v1
YAML DSL + CEL. Advanced plugin rules via WASM/Rhai are extension points.

## Rule structure
```yaml
id: api.missing-authentication
version: 1.0.0
scope:
  primary: api_endpoint
match:
  element_type: api_endpoint
conditions:
  all:
    - expr: element.internet_exposed == true
    - expr: element.authentication.required == false
threat:
  library_id: missing-authentication
  severity: high
evidence:
  template: "{{element.name}} is internet exposed and does not require authentication."
recommendations:
  - control_id: authentication-required
```

## Context
Controlled context includes element, source, target, incoming/outgoing flows, boundary, assets, data, model, project and tags.

## Traversal
Configurable maximum depth; default 3. No arbitrary database access from CEL. Complex graph queries use approved query functions.

## Execution
Manual, API and CLI Analyze are always available. Per-model Analysis Policy (`PUT /threat-models/{id}/analysis-policy`) can also enqueue the same job on architecture save, on publish, or every `schedule_hours` (1–168). Policy-triggered runs use `wait=false` and skip if a claimable analysis is already queued or running. Default policy is all off.

## Rule packs
Core, Web, API, Cloud, Container and STRIDE. STRIDE packs include spoofing at unauthenticated entry, unauthenticated service-to-service calls, repudiation when audit logging is missing, denial of service when rate limiting is missing on internet-facing processes, tampering when an internet-facing process allows mass assignment, information disclosure when a data store is public, and elevation of privilege when a process or workload is privileged.

Builtin `cloud` and `container` packs add independent evidence-bound rules: unencrypted data stores, internet-exposed unauthenticated queues, workloads/stores/queues outside a trust zone, and host-network workloads. They do not reintroduce `cloud.public-data-store` or `container.privileged-workload`.

## Lifecycle
Draft → Testing → Review → Published → Deprecated → Archived. Published versions are immutable.

## Tests
Positive, negative and regression tests. Simulation is read-only.


---

# SOURCE: `docs/12-control-engine.md`

# Control Engine

## Control
Objective, description, implementation guidance, verification procedure, evidence requirements, owner, status, automation metadata, taxonomy mappings and references.

## Mapping
Threat ↔ Control is many-to-many (`GET`/`POST /controls/{id}/threats`).

## Implementation
A library Control is instantiated in project/model context as ControlImplementation.

Statuses:
Not Implemented, Partially Implemented, Implemented, Verified, Not Applicable (`PATCH /controls/{id}`). Verification records pass/partial/fail.

Verification stores procedure/result/evidence/actor/time.


---

# SOURCE: `docs/13-validation-engine.md`

# Validation Engine

Validation Rules are independent from Threat Rules.

Output levels:
- Error: model cannot safely be analyzed/published.
- Warning: suspicious or incomplete modeling.
- Info: improvement suggestion.

Examples:
- dangling flow
- missing source/target
- boundary inconsistency
- missing protocol
- externally exposed component without required metadata
- invalid taxonomy reference
- duplicate IDs
- invalid revision references

Validation is run before analysis and may also be run independently.


---

# SOURCE: `docs/14-plugin-sdk.md`

# Plugin SDK

## Types
Rule, Import, Export, Analysis and Integration plugins.

## Runtime
Built-in and declarative rules are preferred. Advanced plugins use WASM/WASI and optionally Rhai.

## Manifest
id, name, version, description, author, capabilities, entrypoint, compatibility.

## Host API
Plugins receive configuration defined by Input Contract and obtain data through Host APIs. There is no fixed universal Output Contract; plugins write results through explicit Host APIs.

## Capabilities
model_read, model_write, evidence_write, finding_write, filesystem, network, process. All denied by default.

## Isolation
Plugin cannot directly access database, filesystem, network or process unless explicitly granted. WASM uses capability-oriented host functions.

## Single-file
Built-in plugins/rules can be embedded in the binary. External plugins are optional and live under the data directory.


---

# SOURCE: `docs/15-import-export.md`

# Import / Export

## Canonical
JSON/YAML are the canonical bidirectional Threat Model formats.

## Import pipeline
File/Text/URL → Format Detection → Parser → Normalized Intermediate Model → Validation → Import Draft → User Review → Commit.

Parsers never directly mutate the formal model.

## Formats
v1: canonical JSON/YAML. Markdown/HTML import extract a fenced or `<pre>`/`<code>` canonical payload into the same draft pipeline; PDF import is deferred. External adapters remain reserved.

## Security formats
Generic security finding import: HTTP `POST /api/v1/threat-models/{id}/findings/import` parses SARIF 2.1 into Finding + Evidence (`source=sarif`) without asserting a Threat. SBOM adapters remain reserved.

## Export
JSON, YAML, Markdown, HTML, SVG/PNG diagram. Native PDF remains deferred. `GET /threat-models/{id}/diagram` renders from canonical Architecture.

## External adapters
Adapter interface reserved for Threat Dragon, Microsoft Threat Modeling Tool, IriusRisk and custom enterprise formats; implement only validated formats.


---

# SOURCE: `docs/16-api-specification.md`

# API Specification

## Version
`/api/v1`

## Resource groups
Auth, Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions, Snapshots, Architecture Elements, Data Flows, Boundaries, Threats, Candidates, Risks, Controls, Evidence, Findings (`POST /threat-models/{id}/findings/import` SARIF 2.1), Remediation Tasks, Libraries, Rule Packs, Analysis Runs, Jobs, Reports, Imports/Exports, Audit, API Tokens.

## Patterns
GET list/detail; POST create/action; PATCH update; DELETE only where semantically safe. State transitions use explicit action endpoints where ambiguity exists.

## SSE
Examples:
- `/api/v1/jobs/{id}/events`
- `/api/v1/analysis-runs/{id}/events`

## Authorization
Every endpoint checks authentication, organization membership, permission and object-level access.

## OpenAPI
Generated from utoipa; generated TS client is the only frontend API boundary.


---

# SOURCE: `docs/17-job-system.md`

# Job System

## Why
Analysis, import/export and report generation must not block HTTP requests.

## Queue
SQLite persistent jobs + Tokio workers.

## States
Pending → Queued → Running → Succeeded/Failed/Canceled; Canceling and Retry are supported.

## Job record
id, organization_id, type, status, priority, payload_json, progress, worker_id, attempts, max_attempts, available_at, lease_until, timestamps, error.

## Claim
Use short transactional claim/lease semantics (`BEGIN IMMEDIATE` where appropriate). Workers heartbeat long jobs.

## Concurrency
Global bounded worker pool + per-job-type concurrency + organization quota.

## Progress
Persist coarse progress and stream events through SSE; polling remains fallback.

## Job types
Analysis, Import, Export, Report, Validation, Rule Test, Plugin Execution.


---

# SOURCE: `docs/18-report-system.md`

# Report System

## Reports
Executive Report and Technical Report.

## Snapshot binding
Every generated report records:
- Model Revision
- Rule Pack Version
- Rule Versions
- Risk Model Version
- Control Pack Version
- Analysis Run

This makes historical results reproducible and explainable.

## Pipeline
Report Request → Job → Structured Report Model → Template Engine → HTML → PDF renderer where needed.

## Templates
Templates are versioned and customizable at organization level. Keep rendering independent from domain objects.

## Outputs
PDF, HTML, Markdown. Architecture diagrams can be SVG/PNG.


---

# SOURCE: `docs/19-security-design.md`

# Security Design

## Authentication
Email/password in v1, Argon2id, email verification, reset, rate limits, temporary lock, session management and logout-all. OIDC is reserved; MFA architecture is reserved.

## Authorization
Permission-based RBAC with project-level overrides. Object-level authorization is mandatory.

## Tenant isolation
Every tenant-owned record has organization_id. Repository methods require tenant context. SQLite has no RLS dependency.

## Input security
Validate JSON/YAML, Markdown/HTML/PDF parsing, archive/file paths, URLs and MIME types. Protect against SSRF, path traversal, oversized files and malicious parser content.

## Web security
CSRF strategy, CSP, secure cookies where used, security headers, strict CORS, request size limits and rate limiting.

## Plugins
Capability deny-by-default; sandbox WASM; no implicit network/process/filesystem.

## Secrets
Never store plaintext credentials/API keys/private keys. Store references to external secret providers when needed.

## Platform threat model
The platform itself must have its own threat model and security test suite.


---

# SOURCE: `docs/20-permission-and-audit.md`

# Permission and Audit

## RBAC
Fixed built-in roles plus custom roles. Fine-grained permissions such as:
project.read, project.write, model.read, model.write, model.lock, threat.review, risk.override, control.verify, rule.publish, report.generate, admin.*

## Scope
Organization roles can be overridden at Project membership level.

## Audit
Immutable AuditEvent includes actor, organization, resource type/id, action, timestamp, IP, user agent, before/after, request ID and metadata.

## Retention
Critical security events retained long-term; routine events follow organization policy.

Critical examples: permission changes, risk overrides/acceptance, model publish/lock, rule publish, control verification, token lifecycle.


---

# SOURCE: `docs/21-testing.md`

# Testing

## Backend
Unit, domain, application, API integration, SQLite integration, security and migration tests.

## Frontend
Unit, component, Canvas and E2E tests.

## Rules
Every rule has positive and negative tests; rule-pack changes run regression corpus.

## Security tests
Tenant isolation, IDOR/object authorization, auth/session, upload/path/SSRF, plugin capabilities, audit integrity and API rate limits.

## Quality gates
Backend: fmt, clippy warnings-as-errors, test.
Frontend: lint, typecheck, test, build.
CI must fail on contract/schema/migration/rule regressions.


---

# SOURCE: `docs/22-deployment.md`

# Deployment

## Primary
Single binary:
```bash
./threat-modeling server
```

The binary embeds the React static build and built-in resources.

## Data directory
`THREAT_MODEL_HOME` with:
config/, data/threat-model.db, attachments/, reports/, plugins/, cache/, logs/, backups/.

## Configuration precedence
Defaults → config file → environment variables → CLI arguments.

## Default storage
SQLite + local filesystem.

## Optional storage
S3-compatible backend through StorageBackend abstraction.

## Upgrade
Binary and data are separate. Startup runs SQLx pending migrations safely.

## Backup
Provide CLI backup/restore using SQLite-safe backup and integrity/checksum verification.

## Docker
A minimal single-container image can run the same binary. External database/middleware is not required.


---

# SOURCE: `docs/23-cli.md`

# CLI

Commands:
- `server`
- `migrate`
- `import`
- `export`
- `analyze`
- `validate`
- `report`
- `rule test`
- `rule simulate`
- `plugin`
- `backup`
- `restore`

## CI mode
Headless commands read canonical JSON/YAML and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

CLI uses the same application services as HTTP.


---

# SOURCE: `docs/24-vibe-coding-guide.md`

# Vibe Coding Guide

## Feature loop
Requirement → domain impact → schema/API impact → implementation plan → code → tests → docs → review.

## Agent behavior
Never guess missing security semantics. Search the repository and docs first. Prefer existing abstractions. Do not create parallel domain models for the same concept.

## Definition of done
- Code implemented.
- Migration included if persistence changes.
- OpenAPI/client contract updated.
- JSON Schema/examples updated.
- Tests added.
- Rule tests added for rule changes.
- Security/tenant checks reviewed.
- Docs updated.
- Formatting/lint/typecheck/tests/build pass.

## Safe change order
Domain → migration → application service → API/OpenAPI → generated client → UI → tests → docs.

## No shortcuts
Do not bypass repository authorization, disable audit, write directly to DB from handlers, hardcode tenant IDs, store secrets, or make rules directly mutate formal Threats.


---

# SOURCE: `docs/25-roadmap.md`

# Roadmap

## v1
Professional threat modeling core: Canvas, architecture model, STRIDE/Core/Web/API/Cloud/Container rules, Threat Candidate review, Risk, Control/Verification, Evidence, Findings, remediation, validation, revision, audit, reports, CLI, REST/SSE, SQLite job system, plugins, single binary.

## v1.x
More rule packs, taxonomy mappings, Enterprise ATT&CK catalog + Analyze mappings + coverage matrix + Navigator export (no automatic attack-path), external format adapters, S3, OIDC, MFA, richer integrations.

## v2
AI Agent, code-to-threat-model assistance, advanced Attack View, attack-path reasoning, collaborative editing, Jira/GitLab integrations.

## Explicit principle
AI must enhance evidence-driven engineering rather than replace deterministic security controls.


---

# SOURCE: `docs/26-architecture-decision-records.md`

# Architecture Decision Records

## ADR-001: Rust backend
Rust provides a strong single-binary deployment story, memory safety and a suitable ecosystem for Axum/Tokio/SQLx.

## ADR-002: SQLite
SQLite minimizes operational dependencies and matches the single-file deployment target. Schema and job semantics are designed specifically for SQLite.

## ADR-003: No Redis in v1
Persistent jobs are implemented with SQLite + Tokio workers. A queue abstraction can support another backend later without making it a v1 dependency.

## ADR-004: Domain model first
Canvas state is a projection of the canonical threat model to avoid coupling business semantics to a diagram library.

## ADR-005: Deterministic rules before AI
Security conclusions need repeatability, evidence and auditability. AI is deferred until the deterministic foundation is mature.

## ADR-006: Candidate before Threat
Rules generate candidates, not unreviewed formal threats, to reduce false positives and preserve human accountability.
