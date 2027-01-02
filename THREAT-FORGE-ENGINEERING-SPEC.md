# Threat Forge — Compressed Engineering Specification

> Version: v1 baseline | Backend: Rust | Database: SQLite | Deployment: Single Binary



---

# SOURCE: `AGENTS.md`

# AGENTS.md — Threat Forge

## Mission
Build a professional Security Engineering IDE for SDL, Web/API, Cloud-Native and Microservice threat modeling.

## Non-negotiable architecture
- Backend: Rust, Axum, Tokio, SQLx.
- Database: SQLite is the default (single-binary / local); PostgreSQL is the optional production backend selected by `DATABASE_URL`.
- Deployment: single Rust binary; frontend assets embedded in the binary. Production compose may bundle Postgres.
- No Redis, RabbitMQ, Kafka, Celery, or other required external middleware in v1.
- Default storage: local filesystem; storage abstraction may support S3-compatible backends.
- Frontend: React + TypeScript + Vite, React Router, TanStack Query, Zustand, Radix UI, XYFlow/React Flow.
- API: REST `/api/v1` + SSE.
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

## v2 status (2.1.6)
Delivered in 2.1.6: Reimporting CycloneDX / SPDX SBOM components into an existing model now preserves stored asset classes and additional asset properties. Preview and commit share component matching, including pre-2.1.5 components without bom-ref, SPDXID, or purl. Legacy components with remapped database ids match by the same source format, component name and version when that match is unique; ambiguous components are not merged. Repeated component identities within one SBOM are merged on commit as in preview. Duplicates created by earlier imports are retained. Delivered in 2.1.5: CycloneDX / SPDX SBOM commit into an existing model is additive — existing architecture, data flows, trust boundaries, assets, data objects, security records, and model identity are preserved; components merge by SBOM identity (bom-ref / SPDXID, else purl, else component_uid) so remapped ids still deduplicate; user classification, CIA levels, and element links on matched components are kept; id-only collisions with unrelated rows do not overwrite; components absent from a newer SBOM are retained; import preview matches commit; empty models still take the full SBOM draft; pending pre-2.1.5 SBOM drafts commit additively; canonical JSON/YAML, snapshot restore, and Threat Dragon remain replacement. Delivered in 2.1.4: Stored asset and data object classes and confidentiality, integrity, and availability levels are included in the canonical model used by analysis, exports, and revision snapshots. Imports and snapshot restores preserve these fields, and import previews show changes to them. Delivered in 2.1.3: Threat Dragon imports preserve native v2 data flows and threats from native v1 and v2 files. Delivered in 2.1.2: CycloneDX imports include nested components from both the root components list and metadata.component. Delivered in 2.1.1: Jira/GitLab live issue update for an already-linked finding or remediation (title and description only; existing reference reused; legacy Jira REST links supported), and new Jira creates store the user-facing /browse/<key> URL instead of the REST self link. Delivered in 2.1.0: OWASP Threat Dragon JSON and CycloneDX / SPDX JSON SBOM import through the existing import-draft → human commit path (Threat Dragon threats become reviewable candidates only, never accepted threats or invented evidence); Jira/GitLab live issue create when the operator supplies the credential referenced by `secret_ref` via `THREAT_FORGE_SECRET_<REF>`, storing the resulting issue link as a model reference; four new builtin rules (`identity.missing-mfa`, `web.unauthenticated-admin-interface`, `api.missing-input-validation`, `cloud.unrestricted-egress`) with fixtures, library items, and controls. Delivered through 2.0.8: local AI Agent tool loop, code-to-threat-model drafts (OpenAPI/Dockerfile/Kubernetes), attack-path reasoning + advanced Attack View, in-product collaborative presence over SSE, Jira/GitLab connectors (dry-run + webhook audit), mitigate verification reopen/close loop, requirements UI, acceptance review dates that return expired acceptances to the Risks inbox and organization work counts, with the review date read from the latest acceptance decision so a renewal without a date clears an earlier expiry, with that review date carried through model export, import, and snapshot restore, and expired acceptances counted in the executive report posture and open high/critical count so they agree with the release gate, unfinished findings/remediation (`open` + `in_progress`) staying in Findings Center queues and org work counts, closed risks (accept/reject/false positive/mitigate/verified) clearing their accepted-candidate twin findings and unfinished remediation, and candidate suppressions past their `suppression_expires_at` returning to pending review in the Review tab, Candidates queue, dashboard counts, search, and reports. Delivered in 2.0.13: the technical report marks an accepted risk whose review date has passed as `accepted (expired …)` so it agrees with the release gate and executive posture; recording a rule exception renews an expired row for the same rule instead of returning 409; the Review tab sets and shows suppression expiry; and re-running Analyze refreshes stored evidence on a candidate whose suppression has expired. Delivered in 2.0.14: rule exception expiry accepts a `YYYY-MM-DD` date (valid through that UTC day) or an RFC3339 timestamp, and `PATCH /rule-exceptions/{id}` edits the reason or expiry of an active or expired exception in place from the Review tab. Delivered in 2.0.15: search results for rule exceptions say whether the exception has expired, the same way the Review tab does, and model import, draft commit, snapshot restore, and template apply check and normalize a rule exception expiry the same way the API does. Delivered in 2.0.16: model import, draft commit, snapshot restore, and template apply check and normalize a candidate suppression expiry the same way the suppress API does. Delivered in 2.0.17: accepting a risk through treat or the status patch, and model import, draft commit, snapshot restore, and template apply, check `accept_expires_at` and reject an unrecognized review date, keeping a valid value as written; search results and the Findings Center Risks queue mark an accepted risk whose review date has passed as `accepted (expired …)`. Delivered in 2.0.18: the model Risks tab marks an accepted risk whose review date has passed as `accepted (expired …)` in the risk list and the inspector, and the treatment history marks the review date on the latest treatment as expired once it has passed; an older treatment row keeps its recorded review date as history. Delivered in 2.0.19: the Review tab candidate detail marks a stored suppression expiry that has passed as expired and says the earlier suppression no longer holds, using the same date-only versus RFC3339 rule as the backend. Delivered in 2.0.20: accepting or rejecting a candidate whose suppression has expired, singly or in bulk, clears the earlier suppression expiry, and the Review tab candidate detail no longer shows a suppression expiry on an accepted or rejected candidate. Delivered in 2.0.21: accepting a candidate whose suppression has expired, singly or in bulk, clears the earlier suppression reason, so the Review tab candidate detail no longer shows it as the review reason of an accepted candidate. Delivered in 2.0.22: the technical report rendered from a model file by `threat-forge report` lists only active rule exceptions, the same as the stored technical report, so an expired exception is no longer listed as if it still skipped its rule. Delivered in 2.0.23: the model Risks tab's "only the ones blocking the release" view and its count include an accepted risk whose review date has passed, whatever its band, because the release gate refuses release over an expired acceptance. AI must enhance evidence-driven engineering — never invent Evidence or auto-accept Threat Candidates. Delivered in 2.0.24: export and revision snapshots carry the model's release policy (`gate_policy`, or `null` for the platform defaults), and import and snapshot restore write it back when the field is present, so a copy or a restored snapshot is judged by the same release bar; `threat-forge gate` and the executive report rendered from an exported file start from that policy. Delivered in 2.0.47: a frontend style and detail pass keeps the existing design language while making shared patterns consistent: Findings Center queues and the workspace Reports, Revisions, Assets, Evidence, and Libraries tables show a loading state instead of an empty message while data loads, and a failed load no longer reads as empty; Security requirements, Attack paths, and the Integrations subheadings use the shared display heading role, and the requirements lead paragraph is body copy; record removal (rule exceptions, evidence, assets, data objects, risk models) uses the shared danger button; `btn-link` renders as an inline text link; filter inputs on Candidates, Threats, Scenarios, and Runs name what they filter; asset class options read "third party" instead of `third_party`; and one-off inline styles in Administration and the AI Agent panel became shared classes.

## Still out of scope / deferred
OIDC, Microsoft Threat Modeling Tool / IriusRisk adapters, CRDT canvas co-editing, and SMTP outbox. Live Jira/GitLab create works when `THREAT_FORGE_SECRET_<REF>` is set for the connector `secret_ref`; otherwise dry-run remains available.

## Documentation
Documentation is code. Keep `docs/`, `schemas/`, `rules/`, migrations, API contract and examples synchronized.

`THREAT-FORGE-ENGINEERING-SPEC.md` is generated verbatim from `AGENTS.md`, `README.md` and `docs/*.md`. Never hand-edit it: edit the source document, then run `python3 scripts/generate_spec.py`. CI runs `python3 scripts/generate_spec.py --check` and fails when it is stale.


---

# SOURCE: `README.md`

# Threat Forge

> **提醒：** 本仓库已经由 AI 智能体接管，仅用于研究和实验。使用过程中如出现问题，作者不承担责任。

**A security-engineer-first threat modeling IDE.**

Threat Forge takes a security engineer from an architecture model to reviewed threats, risks, controls, and reports. Analysis is driven by YAML rules. A rule produces a threat candidate, and that candidate becomes a threat only after a person reviews it.

专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。

Current version: **2.1.6**.

## What you can do

- **Architecture canvas.** Draw the system under review. The canonical model is the source of truth; the canvas is a view of that model.
- **YAML rules.** Analyze the model with rule packs written in the built-in expression DSL, including `rule test` and `rule simulate`.
- **Human review of threat candidates.** Candidates are accepted, rejected, or suppressed by a reviewer. Rules do not create threats on their own. A suppression can carry an expiry set on the Review tab; once it passes, the candidate is pending review again in the Review tab, the Candidates queue, and reports.
- **Deterministic attack paths.** Attack-path reasoning over the architecture graph: entry-to-asset paths, with ATT&CK techniques inferred on each hop. Paths are suggestions for review. No path creates a threat without human acceptance.
- **ATT&CK Attack View.** Coverage matrix, Navigator export, and path-linked highlighting. Selecting a path highlights its techniques and architecture elements.
- **Code-to-threat-model drafts.** OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML can produce a canonical architecture draft. The draft still goes through import review before it is committed.
- **Threat Dragon and SBOM import.** OWASP Threat Dragon JSON and CycloneDX / SPDX JSON SBOMs stage through the same import-draft review path. Threat Dragon threats become reviewable candidates only — never auto-accepted threats or invented evidence.
- **Local advisory AI Agent.** The Agent tab can call the existing engines and cite rule, element, and path ids. It does not invent evidence, and it does not accept candidates.
- **Reports.** Technical and executive Markdown reports. Technical reports include the reasoned attack paths.
- **Findings Center.** Queues for findings, risks, and remediation. The Risks queue lists risks still awaiting closure.
- **Mitigate risks.** A mitigate risk closes once every linked control is settled: verified or not applicable. The product re-checks after a control is marked not applicable, deleted, or linked.
- **Acceptance review dates.** Accepting a risk records an optional review date. An expired acceptance blocks release (when the model policy says so), returns to the Findings Center Risks queue, and counts in organization work hints. The review date comes from the latest acceptance decision, so accepting the risk again without a review date clears an earlier expiry. Model exports, imports, and snapshot restores keep each treatment's review date, and the executive report's posture and open high/critical count treat an expired acceptance as open work, matching the release gate.
- **Unfinished work stays visible.** Findings and remediation marked `in_progress` stay in the Findings Center queues and org work counts, matching the release gate.
- **Closed risks clear twin findings.** Accepting, rejecting, or marking a risk false positive resolves the accepted-candidate finding and its unfinished remediation, matching mitigate/verified. Re-opening the risk brings those twins back.
- **Reuse templates and exports.** A template or an exported model can be applied to more than one threat model. Colliding architecture ids get fresh ids.
- **Custom roles.** Administration → Access loads the permissions catalog when creating a custom role.

Collaboration in the product is presence on the Activity tab (who is viewing or editing, over SSE). The architecture lock still gates writes. This is not CRDT co-editing.

Administration → Integrations holds Jira and GitLab connectors. Dry-run can pick findings or remediation from the inbox and build issue payloads. Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.

## Quick start

SQLite, one container:

```bash
openssl rand -base64 32   # put this in THREAT_FORGE_ENCRYPTION_KEY
docker compose up --build # http://127.0.0.1:8080
```

`THREAT_FORGE_ENCRYPTION_KEY` is optional for running the product. Without it, two-factor enrolment is refused rather than storing a plaintext secret.

PostgreSQL production stack:

```bash
cp .env.example .env
# set POSTGRES_PASSWORD and THREAT_FORGE_ENCRYPTION_KEY in .env
docker compose -f docker-compose.prod.yml up -d --build   # http://127.0.0.1:8080
```

The image embeds the frontend bundle and runs as a non-root user.

## Core flow

Threat Model → Architecture → Analysis Run → Rule Engine → Threat Candidate → Human Review → Threat → Threat Scenario → Risk → Treatment → Control → Verification.

## MVP

The MVP binary covers the closed loop:

1. First-run setup (organization + owner, Argon2id)
2. Projects and threat models
3. Architecture canvas (canonical model is the source of truth)
4. Validation engine and YAML rule analysis (built-in expression DSL) via SQLite jobs
5. Candidate review → Threat / Scenario / Risk / Control / Finding / Evidence
6. Technical and executive Markdown reports
7. CLI `server`, `migrate`, `validate`, `analyze`, `rule test|simulate`, `backup`/`restore`
8. REST `/api/v1`, OpenAPI at `/api/v1/openapi.json`, job SSE
9. Optional TOTP second factor with single-use recovery codes

## Two-factor authentication

Set `THREAT_FORGE_ENCRYPTION_KEY` to base64-encoded 32 random bytes to enable TOTP enrolment:

```bash
export THREAT_FORGE_ENCRYPTION_KEY="$(openssl rand -base64 32)"
```

Without it the product runs normally, but enrolment is refused rather than storing a plaintext
secret. The account menu has a Two-factor authentication panel; sign-in asks for a code or a
recovery code once a factor is confirmed.

## Docker

SQLite compose keeps `THREAT_FORGE_HOME` on a named volume with no external database. Prod compose adds Postgres and selects it via discrete `POSTGRES_*` variables.

To verify the image rather than trust it, run `scripts/verify-image.sh` (SQLite) or
`scripts/verify-postgres.sh` (Postgres compose). Both require the image to migrate, answer
`/api/v1/health`, and serve the embedded UI.
`python3 scripts/check_docker_context.py` checks offline that `.dockerignore` still keeps everything
the compile-time `include_str!` and rust-embed reads need.

## Runtime

A single Rust binary embeds the React frontend and runs HTTP, SSE, domain engines and persistent jobs (SQLite by default, or PostgreSQL when `DATABASE_URL` starts with `postgres://`).

```bash
# backend
cargo run -- server --dev --bind 127.0.0.1:8080

# frontend (dev)
cd web && npm install && npm run dev

# production image of the UI, then one binary
cd web && npm install && npm run build
cargo run --release -- server
```

Data directory defaults to `./.threat-forge-home` or `$THREAT_FORGE_HOME`.

Headless CI:

```bash
cargo run -- validate --model examples/example-threat-model.yaml
cargo run -- analyze --model examples/example-threat-model.yaml
# exit 0 pass, 1 findings, 2 validation error, 3 runtime error
```

## Quality gates

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cd web && npm run lint && npm run typecheck && npm test && npm run build
```

## Stack

Rust + Axum + Tokio + SQLx + SQLite (default) / PostgreSQL (optional) + React/TypeScript/Vite + XYFlow + utoipa + SSE.

## Repository layout

- `docs/`: the engineering specification, one document per topic.
- `THREAT-FORGE-ENGINEERING-SPEC.md`: **generated** verbatim from `AGENTS.md`, `README.md` and `docs/*.md`. Never hand-edit it — edit the source document and run `python3 scripts/generate_spec.py`. CI fails when it is stale.
- `scripts/`: repository tooling.
- `schemas/`: canonical JSON Schema and API/domain schemas.
- `rules/`: YAML rule packs (built-in expression DSL) and tests.
- `templates/`: report and model templates.
- `examples/`: sample threat models/rules.
- `migrations/`: SQLx migrations.
- `src/`: Rust application, engines, API and CLI.
- `web/`: React frontend.
- `AGENTS.md`: Coding Agent rules.


---

# SOURCE: `docs/00-product-overview.md`

# Product Overview

## Positioning
Threat Forge is a professional Security Engineering IDE inspired by the usability and structured modeling approach of IriusRisk, focused on SDL, Web/API and Cloud-Native/Microservice scenarios.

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


---

# SOURCE: `docs/02-user-stories.md`

# User Stories

## Security Engineer
- Create a project and threat model from a profile.
- Model architecture with components, flows, assets, data and boundaries.
- Run validation and deterministic threat analysis.
- Review candidates with evidence and explanations, and record a model rule exception so a later Analyze skips that rule.
- Add further scenarios to a formal threat.
- Adjust risk using controlled overrides, and record a manual scored risk optionally attached to a scenario. Risks that are not yet closed (`open`, `in_review`, `treatment_planned`, `deferred`), and accepted risks whose review date has passed, appear in the Findings Center queue (`/findings/risks`) and in the Projects work hint, each row deep-linking to the model's Risks tab. Choosing **mitigate**, implementing the linked control, attaching evidence, and recording a **pass** verification advances the risk to `mitigated` and resolves the twin finding/remediation created on accept, so the release gate is not left stranded on `treatment_planned`. Accepting, rejecting, or marking the risk false positive likewise resolves that twin tracking row.
- Map threats to controls and verify implementations.
- Track findings and remediation, including SARIF scanner import into Findings (not Threats).
- Compare revisions and produce technical/executive reports.

## Architect/Developer
- Collaborate through comments/activity and controlled model lock. Workspace **Activity** lists model comments plus model-scoped audit events (`GET /threat-models/{id}/activity`); comments are async notes (`POST /threat-models/{id}/comments`), not real-time collaborative editing.
- Inspect why a threat was generated. The Threats inspector reuses the originating candidate's recorded explanation when `candidate_id` still resolves; it does not invent one.
- Export/import canonical JSON/YAML (HTTP import also accepts Markdown fenced or HTML `<pre>` wrappers as a reviewable draft until commit). PDF import is deferred.

## Administrator
- Manage organizations, teams, roles, permissions, libraries, rule packs, control packs and retention policies (`/admin/retention`: configure days and run purge; critical audit actions/resources are never purged). Project and model membership grants are retained.

## Rule author
- Author YAML rules with the platform expression DSL.
- Run positive/negative/regression tests.
- Simulate rules without mutating the model (`POST /rules/simulate` or CLI `rule simulate`).
- Publish immutable rule-pack versions.


---

# SOURCE: `docs/03-methodology.md`

# Threat Modeling Methodology

## v1 methods
STRIDE is the default method and is represented through the generic taxonomy/library/rule system. Additional packs cover Core, Web, API, Cloud, Container and Microservice security. Cloud Analyze adds encryption-at-rest, exposed queues, zone membership, and missing network policy; Container Analyze adds host-network workloads, containers running as root, writable container root filesystems, and images not pinned by digest. Web Analyze adds CSRF, insecure cookies, debug error detail, and wildcard CORS; API Analyze adds missing authorization after authentication, and the remaining OWASP API Security Top 10 (2023) controls — excessive data exposure, unrestricted resource consumption, server-side request forgery from a caller-supplied URL, unsafe third-party API consumption, and deprecated versions still exposed. Microservice Analyze adds missing mTLS in addition to unauthenticated mesh spoofing. Public stores and privileged processes remain STRIDE rules so every kit that loads stride can flag them once. An internet-exposed component that can reach restricted data within three flow hops is also a STRIDE information-disclosure candidate, separate from a component that is itself linked to that data. A flow marked high integrity without authentication is a STRIDE tampering candidate. A high-availability flow whose target is not internet exposed and has no rate limiting is a STRIDE denial-of-service candidate, separate from the internet-entry rate-limit rule.

Method coverage is measured, not assumed: every builtin rule must fire on a positive fixture and stay silent on a negative one, and must reference a seeded threat library and control (`tests/rules.rs`). A rule whose OWASP item, CWE, or STRIDE category cannot be evidenced does not ship.

## Business logic and abuse cases
STRIDE alone reaches technical threats. Authorization that fails at the object or function level, and multi-tenant boundaries, are business-logic threats the flow calls out separately, so they have their own rules rather than being folded into `api.missing-authorization` (which only asks whether an authenticated interface records authorization at all):

- `api.object-authorization-missing` (OWASP API1, CWE-639) — the endpoint records authorization but no ownership check, so a client-supplied object id is trusted.
- `api.function-authorization-missing` (OWASP API5, CWE-285) — the endpoint records authorization but no role or entitlement check on the privileged function.
- `api.cross-tenant-access` (OWASP API1, CWE-566) — the component serves multiple tenants and records no authorization at all.

The inputs they read (`authorization.object_level`, `authorization.function_level`, `tenancy.multi_tenant`) are recorded per element in the inspector, and all three default to "not recorded", so a blank field never produces a finding.

## Identity assets
The `identity` pack loads with every kit, because every model has credentials, keys, and privileges. It asks the questions the asset classes exist for:

- `identity.credential-in-transit-unprotected` — a component holding a credential or key sends over a flow that is not encrypted.
- `identity.privilege-escalation-unverified-authorization` — an internet-exposed component holds a privilege asset and records no ownership check, so holding the privilege is enough to use it.
- `identity.credential-reachability` — an internet-exposed component can reach a component that holds a credential or key within the rule's traversal depth.

They read the inventory-derived inputs in `docs/11`, so they only fire when the model records the class.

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

ATT&CK Enterprise is first-class: the instance catalog (tactics, techniques, sub-techniques) lives in `taxonomy_items` with scheme `ATT&CK`. Analyze attaches evidence-bound ATT&CK keys onto candidates. The Workspace matrix is coverage of those mappings, not automatic attack-path reasoning.

## Analysis philosophy
Rules identify candidates. Candidates retain rule ID, rule version, confidence, evidence and affected elements. Human review determines formal Threat status. Threat severity is separate from Risk score.


---

# SOURCE: `docs/04-domain-model.md`

# Domain Model

## Core entities
Organization, User, Team, Role, Permission, Project, ThreatModel, Revision, Snapshot, ArchitectureElement, DataFlow, TrustBoundary, Asset, Data, ThreatCandidate, Threat, ThreatScenario, Risk, RiskTreatment, Control, ControlImplementation, Verification, Evidence, Finding, RemediationTask, Reference, TaxonomyItem, Rule, RulePack, RuleVersion, ThreatLibraryItem, ControlPack, RiskModel, AnalysisRun, Job, AuditEvent, API Token. Integration is planned and has no table yet.

## Team
An organization-scoped roster of users, managed with `GET`/`POST /teams`, `GET`/`POST /teams/{id}/members`, and `DELETE /teams/{id}/members/{user_id}`. Teams exist to group people for organization and reporting.

**A team is not an authorization scope.** The authorization model in Permission and Audit names exactly three permission sources -- the caller's organization role, a project membership override, and a model membership override -- and no resource is team-scoped: `projects` and `threat_models` carry no team link. A role held "at a team" would therefore have nothing to bound. Nor would it add anything: every user already holds an organization role through `users.role_id`, so a second organization-wide role source would make precedence ambiguous (what does a team granting `admin` to a `viewer` mean?) and would silently widen access for existing members. Assignment is likewise deliberately a free-text owner or team label rather than a foreign key, so it does not depend on this table either.

`team_members` is consequently just `(team_id, user_id)`. Adding a member requires `admin.*`, the member must already belong to the caller's organization (the `users` foreign key alone would accept any tenant, and the roster is readable back), re-adding is idempotent, and grant/revoke are audited as `team_member` events. `tests/v1.rs` re-checks a viewer's permissions after they join a team, so wiring team membership into authorization cannot happen without a deliberate change to this design.

## ThreatModel
Lifecycle status plus kit `profile` (`sdl`, `web-api`, `cloud`, `microservice`). `approved_by`/`approved_at` record who approved the model and when: the `in_review -> approved` transition requires `model.approve` rather than the `model.write` every member holds, so the drafter cannot approve their own model, and the decision is a recorded fact rather than something inferred from the audit log.

`GET /threat-models/{id}/remodel-signals` (`model.read`) compares the workspace against the revision the last successful analysis read and reports what changed: a new internet-facing entry point, newly recorded sensitive data or a credential/key/privilege asset, a new third-party dependency, a change to an element's authentication or authorization input, or architecture changes generally. It is advisory -- nothing is blocked -- and it reports nothing when no analysis has run yet, because there is no baseline to drift from.Export and revision snapshots include `architecture_locked`. Snapshot restore writes that flag back, including unlocking a model that was locked after the snapshot, and requires `model.lock` when the live model is locked or the captured flag differs. A file or older revision without the field leaves the stored lock alone. File import does not change the lock. Export and revision snapshots include lifecycle `status`. Snapshot restore writes that status back, including a jump the transition graph would reject, and records a `transition` audit. It does not fire the publish analysis trigger. A file or older revision without `status` leaves the stored lifecycle alone. File import does not change it. Export and revision snapshots include `profile`, and restore or import writes that kit back, including a null name when the model had no kit. A file or older revision without the field leaves the stored kit alone. `analysis_policy_json` stores `{on_save, on_publish, schedule_hours}`; `GET` serializes it as `analysis_policy`. `PUT /threat-models/{id}/analysis-policy` requires `analysis.run`. Default is all automatic triggers off. Export and revision snapshots include `analysis_policy`, and restore or import writes it back, including a scheduled run when `schedule_hours` is set. A file or older revision without the field leaves the stored policy alone. Export and revision snapshots also include `gate_policy`, the release bar stored on the model (or `null` for the platform defaults), and restore or import writes it back when the field is present; a file or older revision without it leaves the stored release policy alone. Analyze context includes `model.project.name` loaded from the owning project; the name is not a column on the threat model.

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
Stores which method scored it (`scoring_method`: `dread`, `cvss_31`, or `matrix`), the breakdown that method's score came from (`calculated_breakdown_json`), and the score itself (`calculated_score`), with an optional override breakdown/final score, each with reason, actor and timestamp. A risk carries one score history: the breakdown is the input the total came from, so the three methods store the same shape and differ only in what a breakdown contains. Re-scoring a risk onto another method (`POST /risks/{id}/rescore`) moves the `calculated_*` columns and keeps the first score in `original_*`, so an organization can change its default model without rewriting history. Manual risks are allowed via `POST /threat-models/{id}/risks` and may attach to a scenario, a threat, or neither. A scenario attachment copies the parent threat when `threat_id` is omitted. Treatment history (`risk_treatments`) records strategy plus lifecycle status. A treatment does not name a control: the mitigating controls of a risk are derived through the threat it came from (`control_implementations.threat_id` plus any `threat_controls` link), which is the relationship the platform already models (see Risk Engine, Treatment coverage).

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

Revision Compare (`GET /threat-models/{id}/diff?from=&to=`) diffs two revision `snapshot_json` CanonicalModel payloads and returns structured added/removed/changed lists for elements, flows, boundaries, assets, data objects, comments, references, rule exceptions, risk treatments, control verifications, evidence, and domain summaries (threats, risks, candidates, controls, findings, remediations). Opening a treatment or verification from that diff selects the parent risk or control (`open_id`), not the history row. Position/size layout drift is ignored. Revisions are written on architecture save, named snapshot creation (fresh workspace capture), and candidate review (accept/reject/suppress and bulk review). Each of those revisions stores the full `security` block, including empty collections. `POST /snapshots/{id}/restore` writes that block back, so threats, risks, findings, and the other security records return to the captured state. Restoring a snapshot whose lifecycle `status` moves the model into `approved` or `published` requires `model.approve` (`403` before any write), and restoring into `published` enforces validation and the release gate against the snapshot's content (`400` before any write if blockers remain); restoring to `draft`, `in_review`, or `archived` requires `model.write`. Candidate severity/assignee patches do not write a revision. Older architecture-only snapshots deserialize with empty domain arrays and without `security`, and restoring one does not erase security records added later.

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

# Database Design

## Principles
- SQLite is the default v1 database (single binary, no external service).
- PostgreSQL is an optional production backend selected by `DATABASE_URL` (`postgres://` or `postgresql://`).
- Enable WAL, foreign keys and appropriate busy timeout on SQLite.
- Use SQLx migrations. SQLite SQL lives in `migrations/`; Postgres SQL is generated into `migrations/postgres/` by `scripts/generate_pg_migrations.py` (same version numbers; never edit the SQLite set for Postgres quirks).
- Keep business-critical fields relational; use JSON only for extensibility.
- Use indexes on organization_id, project_id, model_id, status, severity, created_at and foreign keys.
- Organization-wide search (`GET /search`) uses tenant-scoped `LIKE` queries in v1 for projects, models, threats, scenarios, findings, remediation tasks, risks, controls, pending candidates, assets, data objects, evidence, comments, external references, rule exceptions, and library items. Those model records open the matching tab with that record selected. Assets and data objects both open the Assets tab. Evidence and references open the Evidence tab. Comments open the Activity tab. Rule exceptions open the Review tab. Accepted, rejected, and suppressed candidates are omitted. FTS5 remains the planned acceleration path for large libraries.

## Dual-backend mapping
| Concern | SQLite | PostgreSQL |
| --- | --- | --- |
| Connection | `sqlite://…?mode=rwc` under `THREAT_FORGE_HOME` | `DATABASE_URL=postgres://…` |
| Migrations | `migrations/*.sql` | `migrations/postgres/*.sql` (generated) |
| Booleans | `INTEGER` 0/1 | `BOOLEAN` |
| Integers | `INTEGER` | `BIGINT` |
| Floats | `REAL` | `DOUBLE PRECISION` |
| Timestamps | `TEXT` RFC3339 UTC | same |
| Placeholders | `?` | rewritten to `$1…$n` at runtime |
| Upserts | `ON CONFLICT …` | same |
| Backup CLI | `threat-forge backup` / `restore` | use `pg_dump` / `pg_restore` |

Application code talks through `sqlx::Any` (`DbPool`). Flag columns decode via `DbBool` so SQLite integers and Postgres booleans both work. Search queries use `lower(x) LIKE ?` so case folding stays consistent across backends.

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
threat_models (includes `analysis_policy_json` and `gate_policy_json`; a null gate policy means the platform release defaults)
threat_model_members
model_revisions
model_snapshots
architecture_elements
data_flows
trust_boundaries
boundary_memberships
assets
data_objects
threat_candidates (includes `assignee`)
threats
threat_scenarios
risks (scoring_method plus the calculated/override breakdown JSON and their scores; `original_*` holds the first score once a risk is re-scored)
risk_treatments
controls
control_implementations
verifications
evidence
findings (optional `fingerprint` unique per organization+model for SARIF dedup)
remediation_tasks
references
taxonomy_items (ATT&CK rows add item_kind, parent_key, short_name, tactics_json, revoked)
attack_catalog (singleton Enterprise catalog metadata)
threat_library_items
control_packs
controls (catalog: objective, implementation_guidance, verification_procedure, evidence_requirements, taxonomy)
rule_packs
rule_versions
analysis_runs
analysis_results
rule_exceptions
jobs
api_tokens
audit_events
import_drafts (one pending architecture draft per organization+model)
storage_objects

No table stores a generic graph edge: `DataFlow` is a first-class object and other semantic relationships are domain-specific (see Domain Model). A `relationships` table from the initial migration was never populated and is dropped by `0017`; the same migration drops the placeholder `integrations` table, which no code path referenced. An integration feature will add its own tables when it lands.

`threat_candidates.taxonomy_json` stores Analyze ATT&CK/other mappings for pending candidates. `threat_candidates.assignee` is an optional free-text review owner. `rule_exceptions` stores a model-scoped rule id, reason, and optional expiry that Analyze consults before writing new candidates. `analysis_results.payload_json` stores one row per rule hit for an analysis run, including hits skipped by an active exception (`disposition` `recorded` or `skipped_exception`). `references_table` stores an external title and `http(s)` URL for a record on one model (`model_id`, `related_type`, `related_id`). `threat_model_members` stores a user and role that authorize only that model. `team_members` is a plain `(team_id, user_id)` roster: teams group people for organization and reporting and are deliberately not an authorization scope (see Domain Model), so it carries no role and no query consults it for permissions.

## Backend-specific notes
SQLite: use WAL and `busy_timeout`; foreign keys on every connection. Postgres: reserved column name `type` is stored as `"type"`. Tenant authorization is enforced by application/repository predicates rather than RLS.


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
- Findings Center is one queue per page under `/findings/:section` -- Candidates, Controls, Risks, Findings, and Remediation -- with a section strip that marks the open queue; `/findings` redirects to `/findings/candidates` and an unknown queue redirects to that same first page. Candidates lists pending Threat Candidates (deep link to the model Review tab via `?tab=candidates&selected=`), including the free-text assignee recorded on review, and can filter that queue by an exact assignee label. Controls lists implementations that are not `verified` or `not_applicable` (deep link to the model Controls tab via `?tab=controls&selected=`). Risks lists risks still awaiting closure, including expired acceptances (deep link to the model Risks tab via `?tab=risks&selected=`). Findings lists organization-wide findings (deep link to the model Findings tab via `?tab=findings&selected=`) and defaults to unfinished work (`open` and `in_progress`). Remediation lists unfinished remediation (`open` and `in_progress`; deep link to the model Remediation tab via `?tab=remediation&selected=`), limited to models the caller can read when they lack organization `model.read`. Candidate accept/reject/suppress stays on the model. Projects count hints link to `/findings/candidates`, `/findings/controls`, `/findings/risks`, `/findings/findings`, and `/findings/remediation`, and unfinished finding/remediation counts include `in_progress`.
- Remediation
- Libraries
- Rule Packs
- Analysis Runs (More → Runs) shows history plus the model's Analysis Policy: Analyze on save, Analyze on publish, and an optional 24h/168h schedule. The same view lists the latest run's rule hits, marking rows skipped by an active exception. Automatic Analyze uses the same packs as the Analyze button and does not wait in the browser.
- ATT&CK (More → ATT&CK) is a coverage matrix of Enterprise tactics/techniques. Candidate cells open Review; threat cells open Threats. Export Navigator downloads a layer 4.5 JSON. This is coverage, not attack-path reasoning.
- Reports tab generates technical or executive reports as Markdown or HTML (HTML preview + download, architecture inventory including assets and data objects, **inline architecture SVG**, print CSS for PDF). Technical reports cite each finding's severity, status, and source, each control's status, owner, notes, catalog evidence requirements, control-linked evidence, and the latest verification result when one was recorded, list formal threats with the originating candidate's recorded evidence when it still resolves, list each scenario with its parent threat, actor, and description when those are recorded, and list pending candidates with stored evidence, inventory citations, and recommendation text, and list model comments with the author and body. Executive reports list the same finding lines, raise posture when an open or in-progress high or critical finding remains, and list each remediation task with its linked finding, assignee, and due date when those are recorded. A stored report can be opened again from the history table (`GET /reports/{id}`) by anyone who can read that model, then downloaded from the preview, either as its stored body or as a PDF (`GET /reports/{id}/pdf`) rendered in the server. Administration can override organization report templates.
- Administration is one page per section under `/admin/:section` -- Organization, Users, Teams, Access (custom roles and API tokens), Catalogs (published Rule Packs and Control Packs plus plugin capability listing), Libraries (threat libraries and the taxonomy catalog), Risk models (the three scoring methods, with any organization model promotable to the organization default), Rules (draft, publish, and read-only simulate), Reports (report template overrides), ATT&CK (STIX catalog upload), Retention, and Audit -- with a section strip that marks the open page; `/admin` redirects to `/admin/organization` and an unknown section redirects to that same first page. Administration's Teams page states that membership grants no permissions, then shows each team's roster with a member picker, a per-member Remove, and no role picker -- a team is a grouping, not a grant. The Taxonomy catalog covers STRIDE/CWE/CAPEC/OWASP/NIST/ISO + Custom.
- Audit
- Activity (`/models/:id` Activity tab) posts and lists model comments and merges model-scoped audit events for collaboration without real-time co-editing. A comment may point at a threat, scenario, risk, control, finding, candidate, or remediation that already exists on the model. `?selected=` highlights that comment.
- Audit (`/models/:id` Audit tab) lists audit events for that threat model only (`GET /threat-models/{id}/audit`). Optional exact `action` and `resource_type` query parameters filter that list and `GET /audit-events`. The Audit tab exposes both filters. Model read is enough. Organization-wide `GET /audit-events` still requires `audit.read`. Administration shows the same filtered organization list when the caller holds `audit.read`.

## Canvas
- Node/edge model is projected from domain state.
- Sheet nodes use DFD shapes by element type (entity rectangle, process capsule, app/service rounded rect, API with oxide bar, open-ended store, dotted queue). A kit-agnostic Text stamp (`type: text`) sits on the sheet as wrapping annotation copy — not a DFD component — and is listed first in Stamps for every kit. Default DFD stamp size is 180×72; text stamps default to 220×100; elements can be resized with corner handles when selected, and width/height persist with the architecture.
- Each DFD element exposes a full-side connection rail (hidden until hover/select, live in Connect mode). Text stamps have no rails and cannot start or complete data flows. Drag-connect attaches the flow to the exact point on the stamp edge under the pointer — not only the four midpoints — and stores that side+offset on the flow. After a connection, the sheet returns to Select with the new flow selected so you can slide its endpoints along the stamp edge. Selecting a flow shows draggable endpoints above the stamp rails; the attachment follows the pointer until release, then persists. The canvas fits the sheet once nodes are measured (including on refresh).
- Selected elements and trust boundaries show a clear ink outline; threat/issue badges sit outside the node body so they are not clipped.
- Custom flow edges show protocol labels; crossing flows use dashed strokes and oxide labels; threat/risk/issue marks still paint onto flows. Trust-boundary shells use `pointer-events: none` (with `!important` to beat XYFlow inline styles) so flows inside a zone stay clickable; protocol labels also select the flow. Selected flows show a ghost handle on each segment — drag to bend with a smooth cubic that follows the pointer; double-click the path to insert another point; drag a solid handle onto an endpoint to remove it. Waypoints snap on release and persist in flow `properties_json`. Selected flows can be removed with Delete or the inspector.
- Trust-boundary hit target is a ~12px hollow ring (plus the label and resizer) so interior components stay clickable; dragging a boundary still moves members with it.
- Positions snap to a 20px grid (background dots, React Flow `snapToGrid`, stamp/zone placement, and architecture persist).
- Left palette is grouped: Tools (Select/Connect/Pan), Kit (profile + packs), Stamps (shared Text plus kit glyphs), Sheet (Arrange, Next STRIDE, overlays). Unlocked stamp and zone buttons drag onto the sheet with a pointer gesture (not native HTML5 drag); release over the sheet places at the snapped pointer. Click-to-stamp and the pane context menu stay.
- Trust-boundary membership is inferred from geometry (element center inside a boundary) and persisted as first-class memberships. Saving the canvas does not drop canonical zones when they have not mounted in the graph yet.
- Directed flows are one-way; a flow is marked as crossing when source and target do not share the same boundaries.
- Nested boundary groups via parent_id of the smallest containing boundary.
- Properties panel for components, flows and trust boundaries, including rule inputs (exposure, authentication, encryption).
- Keyboard delete, resizable boundaries, and members that move with a dragged boundary.
- Threat overlay marks open candidates and accepted threats on affected components and flows.
- Risk heatmap overlay uses the highest risk band (`level`) on affected components, so the active DREAD ladder is what colours the canvas.
- Inspector lists linked Threat, Scenario, Risk and Control records and jumps to those views. Those records can also focus their affected canvas subjects.
- STRIDE coverage on a selected component or flow is projected from open threats and candidates; empty categories stay visible as gaps.
- Next STRIDE walks processes and stores left-to-right, preferring subjects that still have uncovered categories (Shift+W).
- Review, Threats, Scenarios, Risks and Controls can focus affected components and flows on the canvas; Analyze stays on the canvas when already there. Workspace Analyze enqueues with `wait=false`, then completes via analysis-run SSE (job poll fallback) before refreshing Review.
- Validation issues paint onto the subject in the issue path. `UNKNOWN_DATA` points at the flow and opens the canvas; `UNKNOWN_DATA_ELEMENT` and `UNKNOWN_ASSET_ELEMENT` open Assets and select that data record or asset. Other issues still focus the canvas subject. Analyze refuses to run while validation errors remain. Publish is refused by the API while any error remains; after Validate, the Publish button stays disabled and names those error codes. Warnings do not block publish. A refused release shows a `release blocker` chip whose entries open the record each blocker names (Risks, Findings, or Controls), so the gate reads as a to-do list. Next to the analysis policy, a **release policy** panel states the model's bar in one sentence and edits it (or restores the platform defaults), so the bar a release is judged by is stored on the model rather than passed in a query string.
- Select, connect, and pan tool modes; Shift-click or box-select; bulk delete and bulk rule flags.
- Cloud Cluster stamps nest inside the smallest VPC that can hold them; selected-zone stamps land inside that trust boundary; later stamps offset so they do not share the same origin.
- Modeling kits switch the stamp vocabulary: SDL, Web/API, Cloud (VPC/Cluster), and Services. The selected kit is stored as the threat model profile and restored when the canvas opens. SDL also stamps a line-shaped Trust boundary — a dashed divider that stretches with the node and bends with the same smooth cubic as data flows (double-click or drag a ghost handle to add a point; drag a bend onto an endpoint or double-click it to remove). The name is off the sheet by default; the inspector can show it on the line. Line boundaries do not wrap members; a flow is marked crossing when its path intersects the polyline.
- The palette lists the rule packs the current kit will run on Analyze (same mapping as the backend profile selector).
- Each kit states its modeling method on the palette (SDL walks STRIDE per process; Web/API flags exposure, authentication, authorization, CSRF, and cookies; Cloud places workloads, stores, and queues in VPC/Cluster and flags encryption at rest, public data, privileged pods, and host network; Services flags unauthenticated mesh calls and missing mTLS). Every kit tells the modeler to link restricted data before Analyze. The kit pack list includes `attack` so it matches Analyze.
- Review shows candidate evidence plus an explanation of evaluated rule conditions, the recorded actual values, linked data/asset/boundary citations, the owning project name when Analyze recorded one, stored recommendation text, and the recorded rule pack version. Pending rows can be assigned, re-severitied, and bulk accepted/rejected/suppressed; reject and suppress still require a reason. The same tab records a model rule exception (rule id, reason, optional RFC3339 expiry) so later Analyze runs skip that rule until the exception is removed or expires.
- Risks inspector records treatment strategy/notes (including **reject**) and scoring overrides with required reasons; it also advances documented lifecycle status (`open` / `in_review` / `treatment_planned` / `mitigated` / `verified` / `accepted` / `false_positive` / `rejected` / `deferred`) and shows treatment history. Risks scores with whichever method the active model declares: the tab renders the five DREAD factors with the live total and band, two Likelihood × Impact axis selects, or the eight CVSS v3.1 base metric selects with the vector they assemble and a field that reads a pasted vector into them, then records the risk (`POST /threat-models/{id}/risks`) with that breakdown and an optional scenario; the override form starts from the risk's own recorded breakdown, and when the risk's method differs from the active model's the inspector says so and offers to score it again with any visible model (showing what it was first scored with). The table lists each risk's stored breakdown (a CVSS row as its vector, a CVSS score in tenths), calculated total, final total with its band, status, and how many controls mitigate the risk through its parent threat (and how many are verified), marking a `mitigate` treatment with no control behind it as unbacked; a "only the ones blocking the release" view — the rows this model's release gate would refuse over, judged by the model's stored release policy (the platform defaults when it has none): the open rows at or above `fail_on_level` (`high` by default) or at or above `fail_on_risk_score` when one is set, plus an accepted risk whose review date has passed whatever its band while the policy fails on expired acceptances, so a settled acceptance is not counted but an expired one is — a scoring-method filter and an ordering narrow it, since a model that switched default methods holds rows from more than one, and the count of what is shown sits beside them. The ordering is reachable two ways: from the control above the table and from the column header it applies to, where the active column marks itself with `aria-sort` and a caret, and clicking the active header reverses it. Choosing an ordering takes that key's own most useful direction (worst-first for score and band, A–Z for a title, newest-first for an update); ties keep the order the API sent, so a list does not shuffle between renders. The create form attaches the risk to a threat directly as well as to a scenario, and choosing a scenario settles the threat because a scenario belongs to one. The inspector repeats that derived state above the treatment controls. The table and inspector name that scenario, and the table opens it: a scenario is a record of its own, so the cell selects it on the Scenarios tab rather than only printing its title (a dangling id still reads as missing, and a risk with none shows a dash). Controls inspector records implementation status/owner, additional threat links, catalog objective/guidance/verification/evidence requirements, and pass/partial/fail verification with notes. Pass is refused in the inspector when the catalog requires evidence and none is linked to that control. The same inspector lists verification history from `GET /controls/{id}/verifications`.
- Remediation inspector updates status (`open` / `in_progress` / `done` / `cancelled`), assignee, and due date.
- Threats tab has a **Record threat** form above the table for a threat the rules did not find (title, severity, optional STRIDE and description); it posts without a `library_id`, so no scenario or risk is invented. The inspector's origin line says the threat was recorded by hand and that no rule explanation exists.
- The shared record inspector (Threats, Scenarios, Risks, Controls, Findings, Remediation) ends with a **Remove <kind>** action, and the Evidence tab has a **Remove** action beside Download. A refused removal surfaces the API's message, so the analyst is told which dependents still reference the record.
- Findings inspector updates lifecycle status (`open` / `in_progress` / `resolved` / `accepted_risk` / `closed`). Workspace Findings can **Import SARIF** and **Export SARIF** (disabled while the model has no findings); Findings Center shows `source` (`accepted_candidate` vs `sarif`).
- Threats inspector updates lifecycle status (`open` / `in_progress` / `mitigated` / `accepted` / `closed`); mitigated and accepted leave STRIDE gap coverage like closed. When the threat still points at a candidate, the inspector shows that candidate's recorded conditions, citations, and recommendations. A missing candidate is stated as missing. Library threats say they came from the library and do not pretend a rule fired.
- Internet-facing processes expose audit logging, rate limiting, privileged workload, host network, runs-as-root, read-only root filesystem, network policy (default on), image pinned by digest (default on), mass assignment, authorization, response filtering (default on), request size limit (default on), fetches user-supplied URL, URL allowlist (default on), consumes third-party API, validates third-party response (default on), debug errors returned, wildcard CORS, and deprecated version as rule inputs. Applications additionally expose CSRF protection and Secure cookies (default on) plus the same OWASP API inputs. API endpoints expose authorization (default on), mass assignment, and the same OWASP API inputs. Microservices expose privileged, host network, runs-as-root, read-only root filesystem (default on), network policy (default on), image pinned by digest (default on), and mTLS (default on). Data stores expose public reachability and encryption at rest. Queues expose internet reachability and authentication. Inputs whose control is expected to be in place render from their default, so the inspector shows them as on until the modeler records otherwise. Analyze treats a store, workload, or queue with empty trust-zone membership as outside the zone.
- Arrange lays a DFD left-to-right and wraps trust boundaries around members; nested zones keep a parent ring around their children instead of stacking the same box. Text stamps stay where they were placed.
- Connecting two components drafts a one-way flow (HTTPS, SQL, AMQP, or gRPC from component types) and opens it in the inspector. The flow inspector can mark inventory data objects that ride that flow, plus classification and CIA. Saving keeps `data_ids` and those properties. Analyze treats inventory records as carried by both ends when deciding whether restricted data is reachable, and treats a confidential/restricted/secret/high classification or confidentiality as `flow.classified`. In Connect mode, click a source then a target. Unauthenticated service-to-service gRPC is a spoofing candidate.
- Minimap for orientation on larger diagrams.
- Keyboard: V select, C connect, H pan, Shift+A arrange, Shift+W next STRIDE, Escape deselect, Delete. Mod+Z / Mod+Y undo and redo the last architecture persist in this canvas session. Mod+C copies the selection; Mod+V pastes a clone offset by one grid cell. Bare C/V stay Connect/Select.
- Right-click empty sheet opens a context menu: add the shared Text stamp, current-kit stamps, or zones at the snapped cursor (top-left), or Delete selection / Arrange / Next STRIDE / Export SVG. Add and Delete are disabled while locked; Arrange, Next STRIDE, and Export SVG remain available. Export SVG downloads the canonical architecture diagram (`GET /threat-models/{id}/diagram?format=svg`), not a screenshot of the editor.
- Command Palette lists Undo, Redo, and Paste for the open canvas (same rules as the shortcuts). Workspace commands include Download diagram SVG and Download diagram PNG. Typed queries also search threats, scenarios, findings, remediation tasks, risks, controls, pending candidates, assets, data objects, evidence, comments, external references, and rule exceptions, and open the matching model tab with that record selected. Assets and data objects both open the Assets tab. Evidence and references open the Evidence tab. Comments open the Activity tab.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.
- Workspace Export downloads the canonical architecture as YAML, Markdown, or HTML (the last two wrap YAML so they re-import). Import uploads YAML/JSON, Markdown (fenced canonical), or HTML (`<pre>`/`<code>`) into a pending draft (disabled while locked). PDF files are rejected as deferred. A review strip shows the diff and issues; Commit architecture writes the live model, Discard draft drops it. Command Palette mirrors both actions and adds diagram SVG/PNG download (`GET /threat-models/{id}/diagram`). Locked models can still download the diagram. Load example still commits the sample in one step.
- Evidence tab lists model evidence and creates note/URL/file citations optionally linked to a threat, scenario, risk, control, finding, candidate, or remediation that already exists on the model. `?selected=` highlights that evidence row or external reference. The same tab records external references (title, `http(s)` URL, record type, record id chosen from that model's records) and can remove them. File uploads use local attachment storage (`storage_ref`) with download. Inspectors can still add notes on a selected record.
- Projects page can manage project membership role overrides (grant/revoke) so organization-scoped roles can be elevated only within a project. Each model row can also grant a role that applies only to that threat model.
- Assets and Data object rows can be removed from the inventory (tenant-scoped delete).
- Assets can be linked to architecture elements (`properties_json.element_ids`); invalid element IDs are rejected. Linked assets can focus those subjects on the canvas.
- Data objects can likewise link to architecture elements and jump to the canvas.
- Controls can be added from the catalog (Controls tab or Libraries → Add to model), optionally linked to a threat, then verified.
- Threat library items can be added to the open model (Libraries → Add to model), creating a formal threat plus scenario, risk, finding, remediation, and evidence (`generated_by=library`). The Libraries tab filters by the model's project (global + org + project), shows scope, can create project-scoped items, and optionally passes `affected_element_ids`. Library and control catalog rows show taxonomy mappings; control catalog rows also show evidence requirements. Threats inspector can edit mappings against the shared catalog.
- Revisions (More → Revisions) compares two snapshots. The diff lists architecture, assets, data objects, comments, references, rule exceptions, risk treatments, control verifications, evidence, plus domain summaries for threats, risks, candidates, controls, findings, and remediation, and can open the matching workspace tab. Restoring a named snapshot writes the captured `security` block back, including an empty block, so later risks, findings, and comments disappear, and writes `architecture_locked` and lifecycle `status` back when the snapshot recorded them. An older snapshot that has no `security` block leaves those records in place. A locked model can still be restored by someone who can lock it.
- Workspace tabs keep Canvas through Remediation in the tablist. Runs, Revisions, Assets, Evidence, Libraries, Reports, Activity, and Audit sit in a More menu; the trigger shows the open overflow view.
- Workspace toolstrip keeps a compact Template menu (from `GET /templates`); choosing an item applies it. Command Palette lists each template the same way.
- Scenarios can be edited in the Scenarios inspector (title, actor, description) via `PATCH /scenarios/{id}`. The Scenarios tab can add another scenario on an existing threat (`POST /threat-models/{id}/scenarios`).
- Findings can open an additional remediation task beyond the one created on accept.
- Planned: additional stamp vocabularies.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views. Account menu supports change password, two-factor authentication, local email verification, and sign-out-all; the login page includes password reset (local one-time token).

## Two-factor authentication
The login page has a second step: when `POST /auth/login` answers with `mfa_required` instead of a token, it asks for the 6-digit authenticator code or an unused recovery code and posts it to `POST /auth/mfa/verify`. A challenge is never treated as a session, so nothing is stored until verification succeeds. The account menu opens a Two-factor authentication panel driven by `GET /auth/mfa`: when the server has no `THREAT_FORGE_ENCRYPTION_KEY` it explains that enrolment is unavailable rather than offering a button that would fail; otherwise it either offers Enable (showing the base32 secret and provisioning URI once, then confirming with a code and displaying the recovery codes once) or, when enabled, shows the remaining recovery-code count and asks for the account password plus a code to disable.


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

## Database access
`src/db.rs` exposes `DbPool` (`sqlx::AnyPool`). Call sites use `crate::sql!` / `sql_as!` / `sql_scalar!`, which rewrite `?` placeholders to `$n` when `DATABASE_URL` selects PostgreSQL. SQLite remains the default when `DATABASE_URL` is unset.

## Axum
REST resources under `/api/v1`. SSE endpoints for jobs/analysis/report progress.

## Error contract
```json
{"error":{"code":"THREAT_FORGE_LOCKED","message":"Threat model architecture is locked","details":{},"request_id":"..."}}
```

## API contract
utoipa generates OpenAPI from Rust definitions. The frontend hand-maintains a TypeScript client against that OpenAPI contract; automated OpenAPI→TS generation is planned but not the only allowed v1 path.


---

# SOURCE: `docs/09-threat-engine.md`

# Threat Engine

## Pipeline
Model Revision → Validation → Analysis Run → Rule Context → Rule Evaluation → Candidate Fingerprint → Candidate Store → Human Review → Threat.

Analysis Run `trigger` is `api` for manual/API/CLI Analyze, or `save` / `publish` / `scheduled` when Analysis Policy enqueues the same job.

## Candidate metadata
rule_id, rule_version, rule_pack_version, source, generated_by, confidence, severity, affected_element_ids, evidence, recommendations, fingerprint.

## Deduplication
Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while all rule sources/evidence remain traceable.

## Explainability
For every candidate expose rule, scope, evaluated conditions, actual values, traversal, evidence and recommendation. Review and technical reports show the stored recommendation strings; they omit blank or non-string entries and do not invent missing advice.

## Review
Accept, reject, suppress, **severity and assignee edits** (`PATCH /candidates/{id}`), and **bulk review** (`POST /candidates/bulk`, max 100 ids). Suppression and rejection still require a reason. Bulk validates every id in the tenant first, then applies. Severity is `info|low|medium|high|critical`; accept materializes the patched severity onto the Threat. Assignee is a free-text owner/team label, not a user-id foreign key. `GET /candidates` returns that label (null when unset) with each pending row. `assignee` is an optional exact-match query; a blank value lists the whole pending queue. A model rule exception skips new candidates for one rule on later Analyze runs; it does not review rows already stored. Each succeeded run also writes `analysis_results`: one payload per engine hit, marked `recorded` or `skipped_exception`. `GET /analysis-runs/{id}/results` returns those rows to callers who can read the model.

## Threat library
Global System Library + Organization Library + Project Custom Library.
`GET /libraries?project_id=` filters to global + org + that project. Instantiating a library threat (`POST /threat-models/{id}/threats` with `library_id`) resolves project-scoped items for the model's project only (not other projects). Optional `affected_element_ids` attach the threat to canvas elements.
Library items produce a formal Threat (`generated_by=library`) plus Scenario / Risk / Finding / Remediation.

## Manual authoring
`POST /threat-models/{id}/threats` without a `library_id` records a threat the analyst identified rather than one a rule or the library produced. `title` is then required; `description`, `severity` (`low|medium|high|critical`, default `medium`), `stride`, `confidence` (0–1) and `taxonomy` are optional, and `affected_element_ids` must already exist on that model. The threat is stored with `generated_by=manual`, no `candidate_id` and no `library_id`, and **only the threat is created** — no scenario, risk, finding, remediation, or evidence is fabricated, because inventing a treatment nobody decided on would contradict the platform's evidence rule. The analyst adds scenarios and risks as the analysis develops, or accepts a candidate instead. The Threats inspector states that the threat was recorded by hand and that no rule explanation exists, and report lines end with `recorded manually`.

SARIF import (`POST /threat-models/{id}/findings/import`) is not analysis. It stores scanner results as Finding + Evidence (`source=sarif`), never as Threat or Threat Candidate. Re-import skips matching fingerprints. Unique architecture name/id matches are recorded on evidence, not invented as component links when ambiguous.


---

# SOURCE: `docs/10-risk-engine.md`

# Risk Engine

## Three methods
A risk is scored with one of three methods. The **risk model** the organization points itself at
decides which, and each scored risk records the method that produced its numbers, so a model change
re-labels bands without changing what the stored numbers mean.

| Method | `method` | Input (breakdown) | Score |
| --- | --- | --- | --- |
| DREAD (default) | `dread` | `damage`, `reproducibility`, `exploitability`, `affected_users`, `discoverability`, each 1–10 | the sum, 5–50 |
| CVSS v3.1 | `cvss_31` | the eight CVSS v3.1 base metrics | the published base score, 0.0–10.0, stored in tenths |
| Likelihood × Impact | `matrix` | `likelihood` and `impact`, each from the model's own axis | the product |

The three global models are seeded as `Default DREAD@1.0.0` (the platform default),
`CVSS v3.1 base@1.0.0`, and `Likelihood x Impact 5x5@1.0.0`. An organization stores its own model
for a method and sets it as the organization default, which is what overrides them.

### DREAD
The five factors and the official ladder: `5-14 low`, `15-24 medium`, `25-30 high`, `31+ critical`.

### CVSS v3.1
The eight base metrics are scored with the specification's own formula (section 7.1), including the
scope-dependent Privileges Required weights, the impact sub-score, and the Roundup to one decimal
place. The engine's unit tests pin the specification's worked examples (9.8, 6.1, 3.8, 6.9) against
their vectors. The severity ladder is the specification's table: `0.0-3.9 low`, `4.0-6.9 medium`,
`7.0-8.9 high`, `9.0-10.0 critical`.

The stored `calculated_score` is the base score in tenths (`round(base * 10)`, so 9.8 is 98), which
keeps the score column integral and the ladder comparable with the other methods. The breakdown
keeps the exact metric values, and the risk payload carries the canonical vector string
(`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) — as does the report line, so a reader can
reproduce the score rather than take it on trust. A vector with no impact sub-score is 0.0 whatever
the exploitability metrics say, as the specification requires.

### Likelihood × Impact
The score is the product of the two axes. The default ladder is the classic quarters of the product
range: a 5×5 reads `1-5 low`, `6-10 medium`, `11-15 high`, `16+ critical`, and a 3×3 scales the same
way to `1-1 low`, `2-3 medium`, `4-6 high`, `7+ critical`, so a small matrix can still reach
`critical`. An organization can supply its own `bands`.

## Bands
A model carries its own **score ladder**: ascending `bands` of `{max, level}` where every score up
to and including `max` reads as `level`. A definition without bands gets its method's own default
ladder.

The band is **computed on read**, never stored: risk payloads carry `level` derived from
`final_score` against the active model, so re-pointing an organization at another model re-labels
every existing risk. A ladder whose rows are unusable (blank level, no rows) falls back to the
method's ladder; stored bands are sorted, de-duplicated, and their last entry is treated as
open-ended so a score above every cutoff still has a level.

Because the three methods do not share a numeric scale, `level` — not a raw score — is what a gate,
a report, or a canvas overlay compares.

## The definition
`POST /risk-models` (`admin`) stores a definition naming the method:

```json
{"method": "dread"}
```

Other methods:

```json
{"method": "cvss_31"}
{"method": "matrix", "likelihood": [1, 2, 3, 4, 5], "impact": [1, 2, 3, 4, 5],
 "bands": [{"max": 5, "level": "low"}, {"max": 10, "level": "medium"}, {"max": 15, "level": "high"}]}
```

The definition is **normalized before it is stored**: the method's own factors and axes are filled
in where they are missing or unusable, and a missing ladder becomes the method's default. Storing
what the engine would actually use keeps the row from claiming one thing while scoring another. A
definition that names no method is read as DREAD, which is what the platform scored with before
there was a choice.

## Risk record
scoring_method
calculated_breakdown_json
calculated_score
override_breakdown_json
override_score
final_score
original_scoring_method / original_breakdown_json / original_score (the first score, after a re-score)
rescored_by / rescored_at
override_reason
overridden_by
overridden_at
override_direction
level (computed, not stored)
vector (computed from a CVSS breakdown)

Original calculated values are immutable history. `*_breakdown_json` holds the submitted breakdown
tagged with its method (`{"method": "dread", "factors": [...]}`, the eight CVSS metrics, or the two
axes), so the score can always be re-derived from it.

`POST /threat-models/{id}/risks` records a manual risk (`model.write`). Body: `title`, `breakdown`,
optional `threat_id` and `scenario_id`. The breakdown has to match the active model's method, every
value has to be inside that method's range, and a mismatch or an out-of-range value is a `400` that
names the offending input rather than a clamp: a stored score always equals the breakdown the
analyst submitted. The sum or product is stored as calculated and final score with no override. A
scenario must belong to this model; when `threat_id` is omitted it is copied from that scenario, and
when both are set they must match. A threat without a scenario must belong to this model. The call
does not create a finding or a revision. Audit action is `create` on resource `risk`.

## Rule-generated risks
A rule engine knows a candidate's severity, not a full breakdown. Accepting a candidate or
instantiating a library threat therefore derives a defensible starting point per method and records
it as *calculated*, not as a human judgement:

- **DREAD** — every factor is set to the severity's point on the 1–10 scale (critical 10, high 8,
  medium 6, low 4, otherwise 2), so the estimate never reads lower than the severity it came from.
- **Likelihood × Impact** — both axes take the middle of their own axis, so an accepted candidate
  does not arrive at either end of the matrix.
- **CVSS v3.1** — the impact metrics are ranked by severity (critical/high all High, medium
  Confidentiality High and the rest Low, otherwise all Low) with the most exposed exploitability
  reading (network, no privileges, no interaction).

The analyst reviews the result: a rule cannot see the scenario's damage, reproducibility, or
discoverability directly.

## Override
`POST /risks/{id}/override` (`risk.override`) requires `breakdown` and `reason`. The override keeps
the risk's own method: a breakdown for another method is rejected, because scoring a DREAD sum
against a CVSS base score would compare two different scales. Re-score the whole model instead. The
breakdown must satisfy the active model (the same check `create_risk` makes), so an out-of-range
value is rejected rather than silently clamped. `override_direction` records `up` or `down`: a
**downgrade** (the override scores below `calculated_score`) requires a non-blank reason, and an
escalation is recorded with the same shape so the two directions stay comparable. The audit event
carries the reason, the direction, and the method.

## Re-scoring
An override deliberately keeps the risk's own method, so a model change used to leave existing
risks un-editable: a DREAD risk could not be overridden at all while the organization scored with
CVSS, and the only way forward was to record a second risk and delete the first.

`POST /risks/{id}/rescore` (`risk.override`) is the explicit way to move a risk onto another
method. It takes a `breakdown`, an optional `risk_model_id` (omitted means the active organization
default), and an optional `keep_override`.

The **first** re-score records the old method, breakdown, and total in `original_scoring_method` /
`original_breakdown_json` / `original_score`, and later ones leave those alone — so `original_*`
always means "the first score", not "the previous one", and the promise that calculated values are
immutable history survives. Those columns are null until the first re-score, which is exactly what
"never re-scored" means, so an existing row needs no backfill. `rescored_by` / `rescored_at` record
the latest pass, and the audit event carries both methods and both totals.

An override is kept when it was made in the re-scored method; an override made in another method is
discarded and reported in `cleared_override_reason`, because carrying a figure from one scale onto
another would compare two different things. Asking to keep it across methods is a `400` rather than
a silent choice in either direction. The inspector offers the action whenever the risk's method and
the active model's differ, and shows what the risk was first scored with.

The history leaves the platform with the record: a canonical export carries `original_scoring_method`,
`original_breakdown`, `original_score`, `rescored_by` and `rescored_at`, and imports them back, so a
file an auditor reads states that a total was reached from another one rather than looking as though
it was recorded that way. An imported history is validated against **its own** method rather than the
model now in force — the whole reason the risk was re-scored is that the two differ. Reports render
it too (`Insider abuse score=9.8 … (first scored dread 26)`), printing the original on its own
method's scale.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`. `PATCH /risks/{id}/status` advances the risk and appends a treatment-history row; `GET /risks/{id}/treatments` lists that history. Recording a strategy still sets the matching status (`mitigate`/`avoid`/`transfer` → `treatment_planned`, `accept` → `accepted`, `reject` → `rejected`). Closing a risk (`mitigated`, `verified`, `accepted`, `rejected`, or `false_positive`) resolves its accepted-candidate twin finding and unfinished remediation (`open` or `in_progress`); moving it back to open work reopens those twins. A `mitigate` risk in `treatment_planned` becomes `mitigated` once every control behind its threat is settled, where settled means `verified` or `not_applicable` (the same pair the release gate and controls inbox treat as closed). The check runs after a passing verification, after `mitigate` is recorded, after a control is patched to `not_applicable`, after a linked control is deleted, and after a control is linked to the threat, so the order of treatment and verification does not matter. A failed, implemented, or not-implemented control keeps the risk open, and a mitigation with no control behind it is never closed automatically. `avoid` and `transfer` are decisions that do not depend on controls; they stay `treatment_planned` until a person changes the lifecycle status. Canonical export includes that history under `security.treatments` and writes it back on import. Import, draft commit, template apply, and snapshot restore validate every imported risk status against the nine lifecycle statuses (`400` on unknown values) and enforce `risk.override` before writing anything: a caller without `risk.override` may re-import unchanged acceptances and score overrides that the target model already carries, but cannot accept a risk, introduce or alter a score override, or add, remove, or change an `accept` treatment or its review date (`403`). Revision compare lists each treatment by its notes, or by strategy when notes are blank.

**Acceptance is a risk decision**, so it needs `risk.override` rather than the plain `model.write` a treatment otherwise needs, and it requires `notes` as its justification. That holds on both paths that can record it (`treat` with `strategy=accept`, and `PATCH /risks/{id}/status` with `accepted`), so the status endpoint is not a soft way past the guard. An acceptance can carry `accept_expires_at` (its review date); omitted means it never expires. The review date must be a `YYYY-MM-DD` date or an RFC3339 timestamp and is stored as written; anything else is rejected with 400, on both accept paths and on model import, draft commit, snapshot restore, and template apply. The review date in force is the one on the latest treatment recorded for the risk, so accepting an expired risk again without `accept_expires_at` clears the earlier date instead of keeping it. When that date is in the past, the risk returns to the Findings Center Risks queue, blocks the release gate (when the model policy says so), and counts in dashboard `open_risks` so the Projects work hint matches. Recording a treatment is audited as action `treat` on resource `risk`.

## Residual risk
Residual risk stays a human judgement recorded on the risk: the override is the justification, and
the platform reports the state of the treatment chain rather than inventing a reduction formula.

## Treatment coverage
The documented flow runs `Risk -> Treatment -> Control -> Verification`, but a treatment records only a strategy and notes, and a control implementation links to a *threat*. Nothing joins a risk to a control directly, so "what mitigates this risk?" and "is that mitigation implemented?" had no answer.

`GET /threat-models/{id}/treatment-coverage` (`model.read`) derives it instead of storing a second link: a risk reaches its controls through the threat it came from, matching `control_implementations.threat_id` or any additional `threat_controls` link. For each risk the projection reports the latest recorded strategy, how many controls mitigate it, how many of those are currently `verified`, and whether the treatment is *unbacked* -- the latest strategy is `mitigate` while the parent threat has no control attached, so the claim has nothing behind it. `accept`, `avoid`, `transfer` and `reject` are decisions that do not depend on a control, so they are never flagged, and a risk whose `threat_id` is null simply has no mitigating controls to derive. The summary counts total risks, risks with no treatment recorded, unbacked mitigations, and risks with at least one verified control.

The projection is read-only and deliberately transitive: an explicit risk-control table could disagree with the threat-control relationship the platform already models and would give two ways to say the same thing. It does not change any score -- residual risk stays a human judgement recorded on the risk, so the platform reports the state of the treatment chain rather than inventing a reduction formula. Workspace shows the control count on each risk row, marks an unbacked mitigation, and repeats the derived state in the inspector.

## Admin and workspace
Admin → Risk models lists every model with its method, scope, and which one is the default. The
create buttons add an organization model for one of the three methods (DREAD, CVSS v3.1,
Likelihood × Impact) and can set it as the organization default in the same step; any row can be
promoted afterwards, including a seeded global one — selecting a global model copies it into the
organization, so the shared fallback is never edited. An organization's own model can be renamed
(a mistyped name is not permanent) and removed, except while it is the organization default: every
risk's band is read against that model, so removing it would quietly move the organization to the
fallback.

Workspace Risks renders the active model's own form: five DREAD factors with the live total and the
band it reads as, two axis selects for the matrix, or the eight CVSS base metric selects with the
vector they assemble and a **paste field** above them — a scanner hands over
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, not eight choices, so the field reads the vector
(case-insensitively, in any metric order, requiring every metric exactly once) and fills the
selects. A vector that cannot be read says why and leaves the selects alone rather than silently
becoming a different one; the engine re-reads and re-validates on submit either way. The table lists each risk's stored breakdown (a CVSS row as its vector, a CVSS
score in tenths), calculated total, final total with its band, and status, and can be narrowed to the
rows the gate would refuse over and to a single scoring method, with a running count of what is
shown. The inspector opens the override on the risk's own recorded breakdown, so saving it
unchanged is a no-op rather than a silent rescore.

## Migration note
The matrix columns are gone: `risks` carries `scoring_method`, `calculated_breakdown_json`,
`override_breakdown_json`, and the three scores, and the request bodies take `breakdown` rather than
`factors` or `likelihood`/`impact`. A file written before the platform carried a method is read as
DREAD. Stored scores are never reinterpreted across methods: a risk keeps the method it was scored
with, and only its band follows the active model's ladder.


---

# SOURCE: `docs/11-rule-engine.md`

# Rule Engine

## v1
YAML DSL with a built-in boolean expression language (`engines/expr`: comparisons, `and`/`or`/`not` and `&&`/`||`/`!`, field paths). This is **not** Google CEL; rule `conditions[].expr` strings are evaluated by the platform expression evaluator. Advanced plugin rules via WASM/Rhai remain extension points.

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
Controlled context includes element, source, target, incoming/outgoing flows, boundary, assets, data, model, project and tags. `model.project.id` and `model.project.name` come from the owning project when Analyze loads a stored model. `model.project_id` remains. A file or snapshot without a project leaves both null, so an expression such as `model.project.name == "Payments"` does not match. Builtin rules do not key off the project name.

## Traversal
Each rule scope may set `max_depth` (default 3, clamped to 1–3). Analyze walks directed flows upstream and downstream from the matched element, stops at that depth, and does not follow cycles. The element context records `traversal.nodes` (`id`, `name`, `type`, `depth`, `direction`, linked data/assets/boundaries) and `reaches_restricted_data` when any reached node, other than the element itself, is linked to confidential, restricted, secret, or high data, or sits on a flow whose `data_ids` reference such a record. The element's own `handles_restricted_data` flag stays limited to inventory linked directly to that element, so a flow-carried record does not pretend the element stores it. Expressions only read that recorded context. There is no arbitrary database access and no free-form graph query language.

Element rule inputs are booleans on `element` or the element's `properties`. A control that a well-built interface is expected to have (`csrf_protection`, `secure_cookies`, `mtls`, `authorization.required`, `request_size_limit`, `response_filtering`, `url_allowlist`, `response_validation`, `readonly_rootfs`) defaults to `true`, so its rule fires only when the modeler records the control as missing. A risk indicator (`internet_exposed`, `public`, `privileged`, `host_network`, `mass_assignment`, `audit_logging`, `rate_limiting`, `fetches_user_url`, `third_party_api`, `debug_errors`, `cors_wildcard`, `run_as_root`) defaults to `false`, so nothing is inferred from a blank field. Both directions follow the same principle: a rule never invents a conclusion the model did not record.

## Inventory-derived inputs
The asset and data inventory is part of the evaluation context, so a rule can ask what a component holds as well as how it is built. The expression language has no array indexing and no functions, so the platform derives scalars rather than exposing lists:

- `element.handles_restricted_data` -- a linked (or flow-carried) record is classified `confidential`/`restricted`/`secret`/`high`, has a `high` CIA expectation, or is a `credential`, `key`, or `privilege`. Both data objects and assets feed this.
- `element.holds_credential` -- the element holds an asset of class `credential` or `key`.
- `element.holds_privilege` -- the element holds an asset of class `privilege`.
- `element.asset_classes` -- the classes present, for a rule that only needs to know one exists.
- `element.reaches_credential` -- the traversal reached a component holding a credential or key, and the element itself does not.
- Reachability walks carry the same derived values for every node they visit.

A credential is not merely readable data and a privilege is not a credential (`docs/03` names them separately), which is why the classes exist instead of folding everything into `classification`.

## Business-logic inputs
Endpoint authorization is not object-level authorization and neither is a privilege boundary, so each is recorded on its own and `docs/03` gives the three their own rules:

- `authorization.object_level` -- the interface resolves the object from the authenticated subject instead of trusting a client-supplied id (`api.object-authorization-missing`, OWASP API1).
- `authorization.function_level` -- the privileged function checks the caller's role or entitlement (`api.function-authorization-missing`, OWASP API5).
- `tenancy.multi_tenant` -- the component serves more than one tenant, which is a boundary to model rather than a control (`api.cross-tenant-access`).

All three default to "not recorded", so a blank field never produces a finding; the inspector exposes them on the interfaces that can carry them.

`stride.disclosure-reachable-restricted-data` fires when an internet-exposed process, application, API, or microservice does not itself hold restricted data but can reach some within that depth. Accepting it records control `isolate-restricted-data`. It uses library `reachable-restricted-data` and does not invent an ATT&CK technique. A direct link on the exposed element remains `stride.disclosure-restricted-data` only.

## Execution
Manual, API and CLI Analyze are always available. Per-model Analysis Policy (`PUT /threat-models/{id}/analysis-policy`) can also enqueue the same job on architecture save, on publish, or every `schedule_hours` (1–168). Policy-triggered runs use `wait=false` and skip if a claimable analysis is already queued or running. Default policy is all off.

## Rule packs
Core, Web, API, Cloud, Container and STRIDE. Core includes unencrypted data flows, unencrypted flows that carry classified data (`flow.classified`, high, not also the generic unencrypted-flow rule), and unencrypted trust-boundary crossings. STRIDE packs include spoofing at unauthenticated entry, unauthenticated service-to-service calls, repudiation when audit logging is missing, denial of service when rate limiting is missing on internet-facing processes, denial of service when a high-availability flow reaches a target that is not internet exposed and has no rate limiting, tampering when an internet-facing process allows mass assignment, tampering when a high-integrity flow does not require authentication, information disclosure when a data store is public or when an internet-exposed component is linked to restricted data, information disclosure when an internet-exposed component can reach restricted data within `max_depth`, and elevation of privilege when a process or workload is privileged.

`stride.tampering-mass-assignment`, `stride.disclosure-public-data-store`, and `stride.elevation-privileged-workload` live in the stride pack (formerly `api.mass-assignment`, `cloud.public-data-store`, `container.privileged-workload`). Kits that already load stride therefore also match those flags: Web/API gains public stores and privileged processes; Cloud gains mass assignment; Microservice gains public stores. Each switch still yields one Candidate. Builtin `cloud` and `container` packs add independent evidence-bound rules that those retired ids did not cover: unencrypted data stores, internet-exposed unauthenticated queues, workloads/stores/queues outside a trust zone, and host-network workloads. They do not reintroduce `cloud.public-data-store` or `container.privileged-workload`. Builtin `web` and `api` packs add CSRF, insecure cookies, and missing authorization (after authentication is already required). Builtin `microservice` pack adds missing mTLS. `web.missing-csrf-protection` binds library `missing-csrf-protection`, not the authentication library, so CSRF does not inherit T1190.

Builtin `api`, `web` and `container` packs also cover the remaining OWASP API Security Top 10 (2023) items that the authentication, authorization and mass-assignment rules did not reach: `api.excessive-data-exposure` (API3, `response_filtering`), `api.unrestricted-resource-consumption` (API4, `request_size_limit`), `api.ssrf-user-url-fetch` (API7, `fetches_user_url` with no `url_allowlist`), `api.unsafe-third-party-consumption` (API10, `third_party_api` with no `response_validation`), `api.deprecated-version-exposed` (API9, `deprecated`), plus `web.debug-errors-exposed` and `web.permissive-cors` (API8, `debug_errors` and `cors_wildcard`). Container and cloud hardening adds `container.root-user` (`run_as_root`), `container.writable-root-filesystem` (`readonly_rootfs`), `container.mutable-image-tag` (`image_pinned`) and `cloud.missing-network-policy` (`network_policy`), alongside the existing host-network and privileged-workload rules. Each of these binds a dedicated threat library and a control catalog entry, so accepting a candidate records a mapped CWE, OWASP and (where applicable) STRIDE key rather than a generic one. `container.mutable-image-tag` maps to CWE-494 and `cloud.missing-network-policy` to CWE-923; both default `true` because they describe a control a hardened workload is expected to have.

## Rule regression matrix
`tests/rules.rs` is the oracle for the builtin packs. Every rule must have exactly one positive fixture that fires and one negative fixture that stays silent; a rule without a pair, a fixture naming an unknown rule, or a negative fixture that fires all fail the suite. Three further guards keep the packs honest: the sorted rule id list is frozen (rule ids are persisted in `rule_exceptions` and hashed into candidate fingerprints, so a rename would silently orphan stored review decisions), every rule must resolve to a pack that at least one kit profile loads, and every `threat.library_id` and recommended `control_id` must resolve to a row the seed created. Adding a rule therefore means adding its fixture pair, its library item, its control, and its id to the snapshot in the same change.

## Modeling profiles
Analyze selects embedded rule packs from the threat model `profile` (modeling kit). Element context includes linked `assets`, `data`, `boundaries`, and `handles_restricted_data` (true when a linked data object's sensitivity or classification is confidential, restricted, secret, or high). `stride.disclosure-restricted-data` fires only when that flag is true and the component is internet exposed. Accepting it records control `isolate-restricted-data`. The recorded recommendation is that same control. It does not inherit an ATT&CK technique.

- `sdl` → core + stride + attack (mesh spoofing excluded)
- `web-api` → core + stride + web + api + attack
- `cloud` → core + stride + cloud + container + attack
- `microservice` → core + stride + api + container + microservice + attack (includes mesh spoofing)
- unset → full builtin pack

`stride.spoofing-unauthenticated-mesh` belongs to the microservice pack even though its id starts with `stride.`. Analysis runs and candidates record the selected packs as `rule_pack_version` (for example `core@1.0.0+stride@1.0.0+attack@1.0.0`). The `attack` pack is reserved for org-published ATT&CK-specific rules; builtin mappings live on existing libraries/rules. Analyze merges library taxonomy with optional `threat.taxonomy` onto `threat_candidates.taxonomy_json`. Mappings are evidence-bound (for example public unauthenticated entry → T1190; mesh spoofing does not inherit T1190 from the shared `spoofing-entry` library).

Organization-published rule versions (`POST /rule-versions` then `POST /rule-versions/{id}/publish`) are merged into Analyze in addition to the profile packs; the pack version string gains `+org@published`.

A model rule exception (`POST /threat-models/{id}/rule-exceptions`, `threat.review`) records `rule_id`, a required reason, and an optional `expires_at` as a `YYYY-MM-DD` date (valid through that UTC day) or an RFC3339 timestamp. Analyze skips hits for that rule while the exception is active (`expires_at` null or still in the future) and records `skipped_by_exception` on the run summary. The same run still stores each skipped hit in `analysis_results` with disposition `skipped_exception`, and keeps recorded hits as `recorded`. `GET /analysis-runs/{id}/results` lists them. It does not delete pending candidates already stored. A second exception for the same rule on the same model is rejected. `PATCH /rule-exceptions/{id}` changes the reason or expiry of an active or expired exception in place (`expires_at` null or blank clears it), so it does not have to be deleted and recorded again; reviving an expired row is refused with 409 while another active exception exists for the same rule. `DELETE /rule-exceptions/{id}` removes it. File Analyze has no stored model, so exceptions apply only to stored-model runs (HTTP Analyze and Analysis Policy). Creating or deleting an exception is a routine audit event on resource `rule_exception`. Technical reports list active exceptions (rule id, reason, expiry) so a suppressed rule is visible even when it produced no candidate.

## Lifecycle
Draft → Published (v1). Published versions are immutable. `rule.publish` permission is required to publish.

## Tests
Positive, negative and regression tests. Simulation is read-only.

The builtin packs are covered by the rule regression matrix in `tests/rules.rs` (see above), in addition to the per-rule unit tests in `src/engines/rule.rs` that assert the specific severity, STRIDE category, library and recommended control of a hit.

`POST /api/v1/rules/simulate` evaluates `yaml_text` (or a stored `rule_version_id`) against a threat model's canonical architecture and returns hits without inserting candidates. Admin Rule versions UI exposes Simulate against a selected model. CLI `rule simulate` remains available for offline files.


---

# SOURCE: `docs/12-control-engine.md`

# Control Engine

## Control
Objective, description, implementation guidance, verification procedure, evidence requirements, owner, status, taxonomy mappings and references.

Statuses:
Not Implemented, Partially Implemented, Implemented, Verified, Not Applicable, Failed (`PATCH /controls/{id}`).

`GET /control-catalog` returns objective, implementation guidance, verification procedure, evidence requirements, and taxonomy so Workspace can show how to implement and what evidence to record. `GET /controls` lists implementations whose status is not `verified` or `not_applicable`, scoped like the findings inbox, and the dashboard counts them as `open_controls`. Verification (`POST /controls/{id}/verify`) records pass/partial/fail and maps to `verified` / `partially_implemented` / `failed`. `GET /controls/{id}/verifications` lists that history for anyone who can read the model. A `pass` is rejected when the catalog states evidence requirements and no evidence row is linked to that implementation (`related_type=control`). Partial and fail do not require that link. Owner is free text. Canonical export includes each verification under `security.verifications` and writes it back on import. Revision compare lists each verification by its notes, or by result when notes are blank.

Threat ↔ Control is many-to-many: `GET`/`POST /controls/{id}/threats` plus the optional `threat_id` on create/accept. Accepting `stride.disclosure-restricted-data` or `stride.disclosure-reachable-restricted-data` records `isolate-restricted-data`. Accepting `stride.tampering-unauthenticated-integrity` records `authenticate-high-integrity`.


---

# SOURCE: `docs/13-validation-engine.md`

# Validation Engine

Validation Rules are independent from Threat Rules.

Output levels:
- Error: model cannot safely be analyzed or published. `POST /threat-models/{id}/transition` to `published` is refused while any error remains, and the message lists the error codes. Warnings do not block publish. Earlier transitions stay available so review can see the issues.
- Warning: suspicious or incomplete modeling.
- Info: improvement suggestion.

Examples:
- dangling flow (`DANGLING_FLOW`)
- missing source/target
- boundary inconsistency (`BOUNDARY_PARENT_MISSING`, `BOUNDARY_MEMBER_MISSING`, `UNKNOWN_BOUNDARY`, `BOUNDARY_CYCLE`)
- missing protocol (`MISSING_PROTOCOL`)
- externally exposed component without required metadata (`EXPOSED_WITHOUT_AUTH_METADATA`)
- duplicate IDs (`DUPLICATE_ID`)
- flow `data_ids` that do not match an inventory data record (`UNKNOWN_DATA`)
- data-record `element_ids` that do not match an architecture element (`UNKNOWN_DATA_ELEMENT`)
- asset `element_ids` that do not match an architecture element (`UNKNOWN_ASSET_ELEMENT`)

Invalid taxonomy references are rejected on threat, library, and control mapping writes (`invalid taxonomy reference`), not by architecture validate. Invalid revision ids 404 on restore and diff.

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
File/Text → Format Detection → Parser → Normalized Intermediate Model → Validation → Import Draft → User Review → Commit.

Parsers never directly mutate the formal model. HTTP `POST /api/v1/threat-models/{id}/import` stores one pending draft per organization+model (`import_drafts`). The live architecture is unchanged until `POST /import-draft/commit`. `GET /import-draft` returns the current draft with a live diff and `can_commit`, or a `null` body when nothing is staged — a model with no pending import is an ordinary state, not a missing resource, so the workspace's per-load probe is not an error. `DELETE /import-draft` discards it. Re-import replaces the pending draft. Locked architecture rejects a new draft. Drafts with validation errors stay reviewable but cannot commit.

Internal apply (`import_model`) is reserved for template apply and snapshot restore. Template apply still rejects invalid payloads and does not create a draft. Snapshot restore uses the same apply path: when the revision contains `security`, that block replaces the live security records. A revision without `security` leaves them in place. URL fetch is deferred (SSRF). CLI `import` parses and validates a file; it does not write a stored threat model.

## Formats
v1: canonical JSON/YAML. Markdown import takes the first `yaml`/`yml`/`json` fenced block (or an unlabeled fence). HTML import takes the first `<pre>` or `<code>` block. Both share the HTTP draft parser and CLI `import`/`analyze`/`validate`. PDF import returns an honest deferred error. OWASP Threat Dragon JSON is supported: diagram cells map to elements, flows, and boundaries; threats already present in the file become reviewable candidates (`generated_by=threat_dragon_import`) and are never auto-accepted. Threat Dragon v2 flows use `source.cell` and `target.cell`; the legacy `source.id` and `target.id` fields remain supported. Threats attached to elements, flows, and trust boundaries are read from both the cell itself (v1) and `data.threats` (v2). Threat Dragon v1 properties stored directly on a cell, including flow protocols and encryption flags, are also imported. Microsoft Threat Modeling Tool, IriusRisk, and custom adapters remain reserved.

## Security formats
Generic security finding import: `POST /api/v1/threat-models/{id}/findings/import` accepts SARIF 2.1 JSON (`{content}`) and creates Finding + Evidence (`source=sarif`). It does not automatically assert a Threat, does not fetch URLs, and skips duplicate fingerprints. Unique component name/id matches are recorded on evidence. CycloneDX JSON and SPDX JSON SBOMs import as assets (and light architecture elements for application/container components) through the same draft review path. CycloneDX imports include nested components from both the root `components` list and `metadata.component`, retaining the source parent component name and `bom-ref` in asset properties. The 500-component limit counts top-level and nested components together (excluding the metadata root component itself). From 2.1.5, committing an SBOM into a model that already has architecture or inventory is additive: existing architecture, data flows, trust boundaries, assets, data objects, security records, and the model name/description/environment/tags are kept; SBOM components merge by `properties.source` plus `bom_ref` / `spdx_id`, else `purl`, else parse-time `component_uid` (so omitted bom-ref/SPDXID and remapped ids still deduplicate); matched components keep user classification, CIA levels, and element links; id-only collisions with unrelated rows mint a fresh id instead of overwriting; components present in the model but absent from a newer SBOM are retained (an SBOM is not treated as a full inventory authority). Import preview uses the same merge. An empty model still receives the full SBOM draft, including light architecture and SBOM-derived identity. Pending SBOM drafts from older versions commit with this additive behavior. Canonical JSON/YAML import and snapshot restore remain full replacement; Threat Dragon import is unchanged. SPDX XML/tag-value remains reserved. From 2.1.6: Reimporting CycloneDX / SPDX SBOM components into an existing model now preserves stored asset classes and additional asset properties. Preview and commit share component matching, including pre-2.1.5 components without bom-ref, SPDXID, or purl. Legacy components with remapped database ids match by the same source format, component name and version when that match is unique; ambiguous components are not merged. Repeated component identities within one SBOM are merged on commit as in preview. Duplicates created by earlier imports are retained.

## Export
JSON/YAML exports and new revision snapshots include each asset's and data object's stored `asset_class`, `confidentiality`, `integrity`, and `availability` when set. Importing those files or restoring those snapshots writes the fields back. The same canonical inventory is used by analysis. Import previews mark an inventory record as changed when any of these fields differs. Unset fields are omitted from exports. Exports and snapshots created before 2.1.4 do not contain these fields and cannot recover values that were omitted; create a new export or snapshot from the current stored model to preserve them.

JSON, YAML, Markdown, HTML, SVG/PNG diagram. Markdown and HTML wrap canonical YAML so the same file can be imported again. When the model has threats, scenarios, risks, controls, findings, remediations, non-file evidence, references, threat candidates, rule exceptions, risk treatments, control verifications, or comments, export adds a `security` block with those records. File evidence stays in local storage and is not copied into the file. Removing evidence (`DELETE /evidence/{id}`) deletes its bytes and its `storage_objects` row as well, so the export never has to account for an orphan. `POST /import-draft/commit` replaces the target model's threats, scenarios, risks, and controls when `security` is present. Findings, remediations, non-file evidence, references, candidates, rule exceptions, and comments are replaced only when that key is present, so an older export does not erase them. Replacing risks and controls deletes their treatments and verifications first; those histories are written back only when the file includes them. Every imported risk status is checked against the nine lifecycle statuses before any write (`400` on unknown statuses, including during draft creation). Draft commit, template apply, and snapshot restore also enforce `risk.override` before mutating the model: callers without `risk.override` can re-import a file whose existing risk acceptances, `accept` treatments (including `accept_expires_at`), and score overrides match the target model, but are refused with `403` without partial writes if the import would accept a risk, add or change an override, or add, remove, or alter an `accept` treatment. Imported candidates are not tied to an analysis run. An id that is free is kept; an id that already belongs to another model is replaced with a new one. The same rule applies to architecture ids (elements, flows, trust boundaries): a template or an export applied to a second model keeps working, ids another model owns are replaced with ids derived from the target model and the original id (so importing the same file into the same model again keeps them), and flow endpoints, boundary members and parents, and imported threat, candidate, and requirement element references follow the replacement. An accepted threat keeps `candidate_id` when that candidate is in the same file, so the recorded explanation still resolves after import. `analysis_policy` and `profile` travel with the file. Import and snapshot restore write them back when the field is present. `gate_policy` travels with the file too: the stored release policy when the model has one of its own, or `null` when the platform defaults are in force. Import and snapshot restore write it back when the field is present, so a copy or a restored snapshot is judged by the same release bar, and `null` puts the platform defaults back. A file or older revision without the field leaves the stored release policy alone, and a file naming a severity the platform does not have is refused. Assets and data objects in the canonical file replace the target model's inventory, including an empty list. Snapshot restore and import also write the captured model name, description, environment, and tags. Applying a template does not rename the target model. Snapshot restore also writes `architecture_locked` when the revision includes it, and can rewrite a locked architecture when the caller holds `model.lock`. Snapshot restore writes lifecycle `status` back when the revision includes it, without walking the transition graph and without firing the publish analysis trigger. Moving a model into `approved` or `published` from a different status requires `model.approve` (`403` before any database writes), and restoring a `published` snapshot enforces referential validation and the release gate against the snapshot's content (using the snapshot's `gate_policy`, or the model's effective policy when omitted, and the organization's current default risk model), returning `400` naming the blockers before any database writes if validation errors remain or the release gate blocks it. Restoring to `draft`, `in_review`, or `archived` continues to work with `model.write`. File import leaves the lock and lifecycle unchanged and still refuses to commit while the model is locked. A file without `security` leaves existing records in place. `GET /threat-models/{id}/export?format=pdf` returns a deferred error instead of another format: canonical-model export to PDF is not a supported target, because a PDF of a YAML model carries no information the file does not. This is separate from report PDFs, which are supported (`GET /reports/{id}/pdf`, see Report System).

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a faithful DFD from the current canonical Architecture (no canvas screenshot, no threat/risk overlays). HTML reports inline the same SVG; Markdown reports keep the text inventory.

## External adapters
Adapter interface reserved for Threat Dragon, Microsoft Threat Modeling Tool, IriusRisk and custom enterprise formats; implement only validated formats.


---

# SOURCE: `docs/16-api-specification.md`

# API Specification

## Version
`/api/v1`

## Resource groups
Auth (email/password plus a TOTP second factor: `POST /auth/login` returns `{mfa_required, challenge, expires_at}` instead of `{token, user}` when the account has a confirmed factor, otherwise the response is unchanged; `POST /auth/mfa/verify` answers a challenge with a 6-digit `code` or a single-use recovery code and issues the session; `GET /auth/mfa` reports `available`, `enabled`, `confirmed_at` and `recovery_codes_remaining`; `POST /auth/mfa/enroll` returns the base32 secret and provisioning URI once; `POST /auth/mfa/confirm` enables the factor and returns the recovery codes once; `POST /auth/mfa/disable` needs the account password plus a valid code), Teams (`GET`/`POST /teams`, `GET`/`POST /teams/{id}/members`, `DELETE /teams/{id}/members/{user_id}`; admin only; a roster that grants no permissions), Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions (`GET /threat-models/{id}/diff` includes assets, data objects, comments, references, rule exceptions, treatments, verifications, evidence, controls, findings, and remediations), Snapshots, Architecture Elements, Data Flows, Boundaries, Threats (`POST /threat-models/{id}/threats` instantiates a library item when `library_id` is given and otherwise records a hand-written threat with `title` required and `generated_by=manual`, creating no scenario/risk/finding/remediation; `DELETE /threats/{id}` is refused while a risk, finding, or control still references it), Candidates (`GET /candidates` org inbox of `status=candidate` rows, including `assignee`, optional exact `assignee` query; per-model `GET /threat-models/{id}/candidates` unchanged; `PATCH /candidates/{id}` updates severity/assignee while pending; `POST /candidates/bulk` accept/reject/suppress up to 100 ids), Scenarios (`POST /threat-models/{id}/scenarios` adds a scenario to a threat on that model; `PATCH`/`DELETE /scenarios/{id}`), Rule exceptions (`GET`/`POST /threat-models/{id}/rule-exceptions` records a reason so Analyze skips that rule until `DELETE /rule-exceptions/{id}` or `expires_at` passes; `PATCH /rule-exceptions/{id}` edits the reason or expiry in place), Model members (`GET`/`POST /threat-models/{id}/members` and `DELETE /threat-models/{id}/members/{user_id}` grant a role on one model; grant/revoke need project admin), Model audit (`GET /threat-models/{id}/audit` lists events for that model; `GET /audit-events` stays organization-wide), Risks (`POST /threat-models/{id}/risks` records a scored risk, optional scenario/threat; `DELETE /risks/{id}`; `GET /threat-models/{id}/treatment-coverage` derives each risk's mitigating controls through its parent threat and flags a `mitigate` strategy with no control behind it; `POST /risks/{id}/treat`; `PATCH /risks/{id}/status`; `GET /risks/{id}/treatments, GET /controls/{id}/verifications`), Controls (`GET /controls` org inbox of implementations whose status is not `verified` or `not_applicable`; `PATCH /controls/{id}` status/owner; `GET`/`POST /controls/{id}/threats`; `DELETE /controls/{id}`; `GET /control-catalog` includes objective, implementation guidance, verification procedure, and evidence requirements), Evidence (`DELETE /evidence/{id}` removes the record, its file bytes and its storage row; refused while it is the last evidence behind a passed verification), References (`GET`/`POST /threat-models/{id}/references` cites an `http(s)` URL on a record that already exists on that model; `DELETE /references/{id}`), Findings (`POST /threat-models/{id}/findings/import` SARIF 2.1 → Finding+Evidence, no Threat; ModelWrite; 8MiB; max 500 results; fingerprint skip; `DELETE /findings/{id}` also removes its remediation tasks; `GET /threat-models/{id}/findings/export` emits a SARIF 2.1.0 log with `application/sarif+json`; ModelRead; findings in `resolved` or `closed` are omitted so a scanner closes their alerts, `accepted_risk` is exported at `note` level, and the emitted `ruleId`/`message`/`uri`/`startLine` reproduce the importer's fingerprint so re-importing an export dedupes), Remediation Tasks (`PATCH`/`DELETE /remediation/{id}`), Libraries, Rule Packs, Analysis Runs, Analysis Policy (`PUT /threat-models/{id}/analysis-policy`), ATT&CK (`GET/POST /attack-catalog`, `GET /threat-models/{id}/attack-coverage`, `GET /threat-models/{id}/attack-navigator`), Jobs, Reports (technical Markdown/HTML cites control owner, notes, catalog evidence requirements, and control-linked evidence; `GET /reports/{id}/pdf` renders the stored report body to PDF, serving `application/pdf` with an attachment filename, for either stored format), Imports/Exports (`GET /threat-models/{id}/export?format=markdown|html` wraps canonical YAML for re-import; canonical `format=pdf` is deferred; `POST /threat-models/{id}/import` creates a reviewable draft from YAML/JSON, Markdown fenced canonical, or HTML `<pre>`/`<code>`; PDF is deferred; `GET`/`DELETE /import-draft` and `POST /import-draft/commit` review or apply it), Diagram (`GET /threat-models/{id}/diagram`), Audit, API Tokens.
 Integrations (GET/POST /integrations/connectors; POST /integrations/connectors/{id}/dry-run/finding/{finding_id} and .../remediation/{remediation_id}; POST create and PUT update /integrations/connectors/{id}/issues/finding/{finding_id} and .../remediation/{remediation_id} with optional reference_id on update; POST /integrations/webhooks/{kind}).
## Patterns
GET list/detail; POST create/action; PATCH update; DELETE only where semantically safe. State transitions use explicit action endpoints where ambiguity exists.

## Risk rows
Three scoring methods coexist, chosen per risk model: **DREAD** (five factors, each 1–10; the score is their sum, 5–50), **CVSS v3.1** (the eight base metrics; the published base score, 0.0–10.0, stored in tenths), and **Likelihood × Impact** (the product of two axes). Every risk payload (the model's risk list, a created/overridden/treated risk) carries `scoring_method`, `breakdown` — the stored input tagged with its method — and `level`: the band its `final_score` reads as under the active risk model, computed on read. Clients render the band from `level` rather than deriving it from the score, so a model with its own ladder is labeled by that ladder.

`POST /threat-models/{id}/risks` (`model.write`) takes `title`, `breakdown`, and optional `threat_id`/`scenario_id`. A risk may name a threat directly, a scenario, both, or neither: a scenario must belong to this model and, when `threat_id` is omitted, it is copied from that scenario; a threat must belong to this model. The breakdown must match the active model's method and every value must be inside that method's range — five `factors` for DREAD, `likelihood`/`impact` for the matrix, or the eight base metrics for CVSS; a mismatch, a missing value, or an out-of-range value is a `400` naming the offending input, never a clamp.

`POST /risks/{id}/override` (`risk.override`) requires `breakdown` and `reason`; the breakdown must be in the risk's own method and satisfy the active model, `override_direction` records `up` or `down`, and a downgrade (below `calculated_score`) is rejected without a reason. Overriding across methods is a `400`. `POST /risks/{id}/treat` with `strategy=accept` and `PATCH /risks/{id}/status` with `accepted` both require `risk.override` plus a non-blank `notes`, and accept an optional `accept_expires_at` review date, which must be a `YYYY-MM-DD` date or an RFC3339 timestamp (stored as written) or the request is a `400`.

`POST /risk-models` (`admin`) stores a definition naming the method (`{"method": "dread" | "cvss_31" | "matrix"}`) and normalizes it before writing: the method's own factors and axes are filled in where they are missing or unusable, and a missing ladder becomes the method's default. A definition that names no method is read as DREAD.

`POST /risk-models/{id}/default` (`admin`) points the organization at any model it can see, including a global one: selecting a global row copies it into the organization rather than editing the shared fallback, so one tenant's choice never changes another's. Setting a default clears the previous organization default, leaving exactly one at a time. Audit action is `set_default` on resource `risk_model`, with `copied_from_global` recording which path was taken. `PATCH /risk-models/{id}` (`admin`) renames an organization's own model, and `DELETE /risk-models/{id}` (`admin`) removes it — refused for a global row (shared with every tenant) and for the organization default (every risk's band is read against it, so removing it would silently move the organization to the fallback). A model belonging to another organization answers `404`, so an id cannot be probed.

`POST /risks/{id}/rescore` (`risk.override`) scores an existing risk again, which is how a risk moves onto another method after the organization changes its default model. Body: `breakdown`, optional `risk_model_id` (omitted means the active organization default), optional `keep_override`. The first re-score records the old method, breakdown, and total in `original_scoring_method` / `original_breakdown_json` / `original_score` — which stay null until then, so they mean "never re-scored" rather than "same as calculated" — and later ones leave them alone. An override belongs to the method it was made with: an override made in the same method is kept, one made in another is discarded and reported in `cleared_override_reason`, and asking to keep it across methods is a `400` rather than a silent choice. Audit action is `rescore` on resource `risk`, carrying both scores and methods. The response is `{risk, scoring_method, previous_score, previous_method, first_rescore, cleared_override_reason?}`. A canonical export carries the same history (`original_scoring_method`, `original_breakdown`, `original_score`, `rescored_by`, `rescored_at`) and imports it back, validating the original against its own method.

`POST /threat-models/{id}/risk-score-preview` (`model.read`) answers what the active model makes of a submitted `breakdown` — `{scoring_method, score, level, vector?, breakdown}` — without recording anything, so a form can show the score before it saves. It refuses a breakdown for another method or an out-of-range value exactly as `POST /risks` does, and writes no audit event.

## Release gate
`GET /threat-models/{id}/release-gate` (`model.read`) returns the gate decision: `allowed`, the report-facing `posture`, the counts behind it, the effective `policy`, and every `blockers` entry (stable `code`, `subject_id`, `detail`). It is judged by the model's stored policy; optional query parameters override individual policy fields for that one read, starting from the stored policy rather than from the platform defaults. An unknown severity is a `400` rather than a policy that silently passes. `GET`/`PUT /threat-models/{id}/gate-policy` (`model.write` to change) reads and writes that policy, and `PUT` with `policy: null` restores the platform defaults. `POST /threat-models/{id}/transition` to `published` runs the same stored policy after referential validation and refuses the transition with the blockers named. See the release-gate document for the policy and blocker list.

## Approval and re-modelling
`POST /threat-models/{id}/transition` to `approved` requires `model.approve` (not `model.write`) and writes `approved_by`/`approved_at`. Lifecycle status changes only through `POST /threat-models/{id}/transition`: `PATCH /threat-models/{id}` (`model.write`) updates name, description, environment, tags, and profile, and refuses a `status` that differs from the current status with 400, so a PATCH cannot skip the transition graph, the `model.approve` check, or the publish validation and release gate; a PATCH that omits `status` or repeats the current status leaves it unchanged. `GET /threat-models/{id}/remodel-signals` (`model.read`) reports what changed since the revision the last successful analysis read, as an advisory list of `{kind, detail, subject_id}` with `analyzed_revision` and `current_revision`. Verification records how a control was checked: `POST /controls/{id}/verify` takes `method` (`code_review`, `unit_test`, `security_test`, `sast`, `dast`, `pen_test`, `manual`) and `procedure`, and `PATCH /controls/{id}` refuses `status=verified` because the check is what requires the evidence.

## SSE
Examples:
- `/api/v1/jobs/{id}/events`
- `/api/v1/analysis-runs/{id}/events`
- `/api/v1/analysis-runs/{id}/results`

## Authorization
Every endpoint checks authentication, organization membership, permission and object-level access.

## OpenAPI
Generated from utoipa and served at `/api/v1/openapi.json`; it is the HTTP contract. Every route the router registers carries a `#[utoipa::path]` attribute and is listed in `ApiDoc`, and `tests/openapi.rs` checks the generated document against the router in both directions: a registered route that is not published fails, and a published route the router does not serve also fails. Request bodies and response shapes are inferred from the handler signatures, so a handler returning a JSON value publishes the path and method without a further schema. The React app currently uses a hand-maintained TypeScript client (`web/src/api.ts`) kept aligned with that contract. Generating a TS client from OpenAPI remains the intended long-term boundary and is not required for v1 correctness.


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

Workspace Analyze uses `POST /threat-models/{id}/analyze?wait=false`, then listens on `/analysis-runs/{id}/events` (with `GET /jobs/{id}` polling if SSE is missed). Both the job and the analysis run are readable only by callers who can read the model in the payload. The API still defaults to `wait=true` for CLI/tests and callers that need a synchronous response. Analysis Policy can enqueue the same analysis job on architecture save, model publish, or a delayed `schedule_hours` tick (`trigger` = `save` / `publish` / `scheduled`).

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
Report Request → Structured Report Model → Template Engine → Markdown or HTML → optional PDF.

Markdown and HTML are stored as the report body. PDF is a render target rather than a stored format: `GET /reports/{id}/pdf` renders the stored body on demand, so a report keeps one source of truth and a PDF can be produced at any time without a second copy in the database. Both stored formats render: HTML reports are flattened to the same block structure as Markdown ones (skipping `<head>`, `<style>` and the inline SVG, and leaving an explicit note that the diagram lives in the HTML report).

## PDF rendering
`engines/pdf` lays text out with the built-in Helvetica/Helvetica-Bold fonts and the standard AFM advance widths, so it needs no font files and no text-shaping dependency. It supports the subset the built-in templates emit — level 1–3 headings, `-` bullets and paragraphs — with word wrapping, a hanging bullet indent, page breaks that keep a heading with its first line, and a per-page footer. A word wider than the column is broken rather than allowed to overflow, and a safety factor on the measured width keeps a metric error from pushing a line past the right margin. The architecture diagram is deliberately not embedded: the diagram SVG carries text, resolving it needs system fonts, and the slim runtime image has none, so the HTML report stays the only rendering that inlines the DFD. Canonical-model export to PDF is a separate, still-deferred path (see Import/Export); this PDF is the report.

## Templates
Built-in templates ship in `templates/report-*.md|html`. Organizations can override any kind/format pair via `GET/PUT/DELETE /api/v1/report-templates`. Rendering stays MiniJinja and independent from domain object structs. Invalid template syntax is rejected on save.

## Outputs
Markdown and HTML are generated in-process. Technical reports carry an **Attack paths** section (deterministic paths reasoned from architecture; never invents threats) and a **Security Requirements** section listing each requirement by its `SR-###` citation, status, title, the testable statement, and the method and procedure it was verified with, so the `Threat -> Requirement -> Control -> Verification` chain is readable in the artifact a reviewer signs off. A file-based report renders the requirements the export carried; the links travel as ids and stay out of the line.
HTML includes an inline architecture SVG (same renderer as diagram download), architecture inventories (elements, flows, boundaries, assets, and data objects) and print CSS for browser print-to-PDF. Markdown keeps the text inventory only. Flow lines include classification and CIA values when those properties are set, and omit the ones that are blank. Technical reports list each finding with its severity, status, and source, including scanner imports (`source=sarif`). Executive reports list the same finding lines so leadership sees open scanner and review findings without the full technical inventory. Posture stays acceptable only when no open high risk (its band reaches the gate's threshold, `high` by default) and no open or in-progress high or critical finding remains. Executive reports state the **release policy** their posture was judged by (`Blocks risks at high or above, findings at high or above, no expired acceptance.`), rendered from the decision the caller passes in or the model's stored policy, so a reader is not left to infer the bar from the verdict. Risk lines carry the band they read as, and each risk's total is printed the way its method states it: a CVSS risk shows its published base score (`score=9.8`, not the stored tenths), while DREAD and matrix totals are integers. A CVSS risk also prints the vector its score came from (`— CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, the override's when one is in force), because a base score on its own is not checkable: a reader with a CVSS calculator can reproduce it from the vector and cannot from the number alone. A re-scored risk also names the total it was first scored with and that method (`(first scored dread 26)`), so a comparison between releases can see that the current figure was reached from another one. An open high finding alone raises posture to high findings; both together say high risks and findings remain open. Resolved findings do not raise it. Both reports list each remediation task with its status, title, linked finding title when that finding still resolves, and assignee or due date when recorded. A task whose finding id does not resolve is marked missing. An empty task list stays empty; the report does not invent a task from a finding title. They list each control with status, owner, notes, catalog evidence requirements, control-linked evidence, and the latest verification result and notes when a verification row exists. They list each formal threat with its severity and status; when the threat still points at a candidate, the line also includes that candidate's rule id, stored evidence text, inventory citations, and recommendation strings. A dangling candidate id is marked missing rather than filled in. Library threats are labeled with their library id and do not receive a rule explanation. They also list each threat scenario with the parent threat title, the actor when one is recorded, and the description when it is non-blank. A scenario whose threat id does not resolve is marked missing rather than filled in. A blank actor is omitted. Risk lines include the linked scenario title when `scenario_id` is set, or `scenario missing` when that id does not resolve. Risks with no scenario omit that suffix. They also list pending threat candidates (`status=candidate`) with severity, rule id, stored evidence text, inventory citations taken from the explanation context (owning project name when recorded, plus linked data, assets, and trust boundaries), and stored recommendation strings. Blank or non-string recommendation entries are omitted. Active rule exceptions are listed with rule id, reason, and expiry when set, so a report shows why a rule was not allowed to create a candidate. Expired exceptions are omitted. External references are listed with title, URL, and related type. Model comments are listed as author, body, and related type when the comment cites a record. Fields that are absent are omitted; the report does not invent them. Accepted, rejected, and suppressed candidates are not repeated in that section. `GET /reports/{id}` returns that stored body only when the caller can read the model; Workspace can reopen it in the preview, download the body again, or download it as a PDF (`GET /reports/{id}/pdf`, `application/pdf`). Reading a report needs `model.read`, so downloading one does too.


---

# SOURCE: `docs/19-security-design.md`

# Security Design

## Authentication
Email/password in v1, Argon2id, email verification, password reset, rate limits, temporary lock, session management and logout-all. OIDC is reserved.

TOTP second factor (RFC 6238) is available on the password path. `POST /auth/login` answers with `{mfa_required, challenge, expires_at}` instead of a session when the account has a confirmed factor; `POST /auth/mfa/verify` answers the challenge with a 6-digit code or a single-use recovery code. A challenge expires after 5 minutes and is burned after 5 wrong codes. Codes are accepted within ±1 time step (30s) so clock drift does not lock a user out. The shared secret is stored only as `base64(nonce || AES-256-GCM ciphertext)` under `THREAT_FORGE_ENCRYPTION_KEY`; when that key is absent enrolment is refused (`available: false`) instead of storing a plaintext secret. Recovery codes are stored as SHA-256 hashes and are single-use. Enrolment, confirmation, success/failure of verification, and disable all write audit events.

v1 local delivery: `POST /auth/password-reset/request` and `POST /auth/email-verification/request` return one-time plaintext tokens in the API response (tokens are stored only as SHA-256 hashes). SMTP outbox is reserved. Setup owners are marked verified; invited users start unverified. `POST /auth/change-password` keeps the current session and revokes others; password-reset confirm and logout-all revoke every session for the user.

## Authorization
Permission-based RBAC with project-level overrides. Object-level authorization is mandatory.

## Tenant isolation
Every tenant-owned record has organization_id. Repository methods require tenant context. SQLite has no RLS dependency.

## Input security
Validate JSON/YAML, Markdown/HTML/PDF parsing, archive/file paths, URLs and MIME types. Protect against SSRF, path traversal, oversized files and malicious parser content.

## Web security
CSRF strategy, CSP (`Content-Security-Policy` with `default-src 'self'` and `frame-ancestors 'none'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, secure cookies where used, strict CORS, request size limits and rate limiting.

## Plugins
Capability deny-by-default; external manifests load from `{THREAT_FORGE_HOME}/plugins/*/manifest.json` with denied capabilities stripped. WASM sandbox execution is deferred.

## Secrets
Never store plaintext credentials/API keys/private keys. Store references to external secret providers when needed.

## Platform threat model
The platform itself must have its own threat model and security test suite.


---

# SOURCE: `docs/20-permission-and-audit.md`

# Permission and Audit

## RBAC
Fixed built-in roles plus custom roles. Fine-grained permissions such as:
project.read, project.write, model.read, model.write, model.lock, model.approve, threat.review, risk.override, control.verify, requirement.verify, rule.publish, report.generate, analysis.run, audit.read, admin.*

`rule.publish` gates `POST /rule-versions/{id}/publish` (draft → published). Draft rule versions are created with `POST /rule-versions` (admin). Published versions are treated as immutable.

## Scope
Organization roles can be overridden at Project membership level, and again on a single threat model. These three sources are the whole authorization model: **teams are not one of them**. A team (`docs/04`) groups people for organization and reporting and grants nothing, so a team member's permissions are exactly their organization role plus any project or model override.

`GET/POST /projects/{id}/members` lists and grants enriched memberships (`email`, `display_name`, `role_name`).
`DELETE /projects/{id}/members/{user_id}` revokes a project override.
`GET/POST /threat-models/{id}/members` and `DELETE /threat-models/{id}/members/{user_id}` grant a role that applies only to that model. Grant and revoke require project admin, not the model role itself, so a model member cannot widen access.
Authorization checks (`on_project`, then `on_model`) accept the caller’s organization permissions, a matching project-membership permission, or a matching model-membership permission. A model role does not open sibling models or other projects. The same role's permissions apply to that model's writes: architecture, threats, risks, controls, evidence, comments, analysis, and reports. Shared catalogs (libraries, taxonomy, control catalog, templates) are readable when any membership grants `model.read`. Analysis jobs and runs are readable only when the caller can read the model named in the job payload or run. Projects and model lists for a caller without organization `project.read` include only the projects and models that membership actually opens. Dashboard counts, search, and the organization candidate, control, finding, and remediation inboxes use the same scope: organization `model.read` sees every model; otherwise only models the caller can read. Workspace Audit lists events for the open model (`GET /threat-models/{id}/audit`) for anyone who can read that model, and the tab filters by exact action and resource type. Optional exact `action` and `resource_type` query parameters filter that list and `GET /audit-events`. Administration lists the organization-wide events when the caller holds `audit.read`, with the same filters. `GET /audit-events` remains organization-wide and requires `audit.read`.

## Audit
Immutable AuditEvent includes actor, organization, resource type/id, action, timestamp, IP, user agent, before/after, request ID and metadata.

## Retention
Critical security events retained long-term; routine events follow organization policy configured at `GET/PUT /api/v1/retention-policy` (admin). `POST /api/v1/retention-policy/purge` deletes aged routine audit events, reports, jobs, and analysis runs for the organization.

Critical examples: permission/token/user lifecycle, project and model membership grants (`project_member`, `threat_model_member`), team roster changes (`team_member`, which grant nothing but are still administrative acts), risk overrides/acceptance, risk status changes (`status`), model lock/transition, control verification (`verify`), password/email auth events, two-factor events (`mfa_challenge`, `mfa_failed` on resource `user`; `mfa_login` on resource `session`; `mfa_enroll_started`, `mfa_enabled`, `mfa_disabled` on resource `user`), retention changes, import commit (`import_commit`), ATT&CK catalog import (`attack_catalog_import`), SARIF finding import (`import`). These actions are never purged. Recording a manual risk uses action `create` on resource `risk` and is routine.
Routine examples: comment create/delete, generic model writes, analysis churn that is not security-critical, import draft create/discard, rule exception create/delete (`rule_exception`), external reference create/delete (`reference`), and core record removal, which audits `delete` on `threat`, `threat_scenario`, `risk`, `control`, `finding`, `remediation`, or `evidence` with the owning model in the metadata.

Defaults: routine audit 365d, reports 365d, jobs 90d, analysis runs 365d (1–3650 allowed).


---

# SOURCE: `docs/21-testing.md`

# Testing

## Backend
Unit, domain, application, API integration, SQLite integration, security and migration tests.

## Frontend
Unit, component, Canvas and E2E tests.

## Rules
Every rule has positive and negative tests. `tests/rules.rs` enforces the rule regression matrix: each builtin rule must have exactly one positive fixture that fires and one negative fixture that stays silent, the sorted rule id list is frozen, every rule must belong to a pack some kit profile loads, and every referenced `threat.library_id` and recommended `control_id` must resolve to a seeded row. Adding a rule without its fixtures, library item, control, or snapshot entry fails the suite.

## API contract
`tests/openapi.rs` parses the router registrations out of `src/api.rs` and requires the generated OpenAPI document to match them exactly, in both directions. A route without a `#[utoipa::path]` attribute, or a published route with no route, fails the suite.

## Packaging
`scripts/generate_spec.py --check` fails when the generated specification drifts from `docs/`. `scripts/check_docker_context.py` fails when `.dockerignore` would drop something `include_str!` or rust-embed reads at compile time. The CI `image` job builds the container and requires it to migrate, serve `/api/v1/health` and the embedded UI, and run unprivileged.

## Security tests
Tenant isolation, IDOR/object authorization, auth/session, upload/path/SSRF, plugin capabilities, audit integrity and API rate limits.

## Quality gates
Backend: fmt, clippy warnings-as-errors, test.
Frontend: lint, typecheck, test, build.
CI must fail on contract/schema/migration/rule regressions. CI runs `cargo test --no-fail-fast` so one failing test target cannot hide the rest.


---

# SOURCE: `docs/22-deployment.md`

# Deployment

## Primary
Single binary:
```bash
./threat-forge server
```

The binary embeds the React static build and built-in resources.

## Data directory
`THREAT_FORGE_HOME` with:
config/, data/threat-forge.db (SQLite only), attachments/, reports/, plugins/, cache/, logs/, backups/.

When `DATABASE_URL` points at PostgreSQL, the relational store lives in Postgres; `THREAT_FORGE_HOME` still holds attachments, reports, plugins, cache, logs and backups.

## Configuration precedence
Defaults → environment variables → CLI arguments.

## Environment variables
- `THREAT_FORGE_HOME` — data directory (default `./.threat-forge-home`).
- `THREAT_FORGE_BIND` — listen address (default `127.0.0.1:8080`).
- `DATABASE_URL` — optional. `postgres://` / `postgresql://` selects PostgreSQL; `sqlite:` / omit keeps the default file under `THREAT_FORGE_HOME`. Credentials in the URL must be percent-encoded (e.g. `/` → `%2F`).
- `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` — alternative to `DATABASE_URL` for compose and other deployments; the app builds a correctly encoded URL. (`PGHOST` / `PGPORT` / `PGUSER` / `PGPASSWORD` / `PGDATABASE` are also accepted.)
- `THREAT_FORGE_DB_MAX_CONNECTIONS` — pool size (default `8`).
- `THREAT_FORGE_ENCRYPTION_KEY` — base64 of 32 random bytes. Encrypts TOTP shared secrets at rest. When unset, two-factor enrolment is refused (`GET /auth/mfa` reports `available: false`) and the rest of the product is unaffected. Generate with `openssl rand -base64 32`.

Secrets are read from the environment only and are never written to the database or a config file.

## Default storage
SQLite or PostgreSQL for metadata + local filesystem for attachment bytes. Attachment bytes live under `{THREAT_FORGE_HOME}/attachments/` keyed `{organization_id}/{model_id}/{evidence_id}_{filename}`; the database stores only metadata (`storage_objects`, `evidence.storage_ref`). `StorageBackend` in `src/storage.rs` is the seam a second backend would implement.

## Upgrade
Binary and data are separate. Startup runs SQLx pending migrations safely (SQLite set or Postgres set, matching `DATABASE_URL`).

## Backup
- SQLite: CLI `threat-forge backup` / `restore` with SHA-256 sidecar. Covers the database only; `attachments/` must be copied separately.
- PostgreSQL: use `pg_dump` / `pg_restore` (compose profile `backup` in `docker-compose.prod.yml`). Copy `attachments/` separately.

## Docker
### SQLite (local / minimal)
`docker compose up --build` runs the single binary as a non-root user with `THREAT_FORGE_HOME` on a named volume. External database/middleware is not required.

### PostgreSQL (one-shot production)
```bash
cp .env.example .env
# set POSTGRES_PASSWORD and THREAT_FORGE_ENCRYPTION_KEY
docker compose -f docker-compose.prod.yml up -d --build
```
Bundles `postgres:17-alpine` (healthcheck, volume, shm) and the app (`DATABASE_URL`, encryption key, healthcheck via `threat-forge health`, `cap_drop: ALL`, `no-new-privileges`). Host port defaults to `127.0.0.1:8080` (`THREAT_FORGE_PORT` overrides). Put TLS termination (Caddy, Traefik, nginx) in front of that bind.

### Verifying the image
The image is verified by running the deployed artefact, not by inspecting the Dockerfile. `scripts/verify-image.sh` builds the SQLite path and requires migrate, `GET /api/v1/health`, embedded UI, and a non-root uid. `scripts/verify-postgres.sh` exercises `docker-compose.prod.yml`. CI runs both.

`scripts/check_docker_context.py` covers the failure a developer without Docker cannot reproduce: `cargo build` embeds `rules/`, `templates/`, `examples/`, `data/attack/` and `web/dist` through `include_str!` and rust-embed, so a `.dockerignore` pattern that drops one of those paths breaks only the image build. The check resolves every compile-time input, accounts for the paths the Dockerfile copies in from an earlier stage, and fails listing any input an ignore pattern would exclude. It needs neither Docker nor the network, and CI runs it on every change.

`scripts/generate_pg_migrations.py --check` fails when `migrations/postgres` drifts from `migrations/`.


---

# SOURCE: `docs/23-cli.md`

# CLI

Commands:
- `server` (`--database-url` / `DATABASE_URL` selects SQLite or PostgreSQL)
- `migrate` (same database URL flags as `server`)
- `health` (probe `/api/v1/health`; used by container HEALTHCHECK)
- `import` (parse/validate a canonical JSON/YAML file, or Markdown/HTML wrapping that payload; does not write a stored model)
- `export` (rewrite JSON/YAML/Markdown/HTML through the same parser as import; `--format` or the output extension selects json, yaml, markdown, or html; canonical PDF is deferred)
- `analyze` (prints the rule hits of a canonical model file and exits 1 when there are any; a hit whose rule has an active rule exception in the file is skipped, the same as a stored Analyze run, and an expired exception no longer skips its rule; hits come from the rule packs of the modeling kit the file carries, the same packs a stored Analyze run selects, and a file without a kit runs the full builtin pack)
- `validate`
- `report` (reads the same wrappers as import; prints Markdown from the file's security records, including findings and risks. Catalog evidence requirements are omitted because the CLI has no control catalog. File attachment bytes are not in the file. The technical report shows the latest verification recorded for each control, the same one the stored technical report shows.)
- `gate` (answers whether a release is allowed for a canonical model file: the same default policy the report prints and the publish transition enforces. `--fail-on-level`, `--fail-on-score`, `--fail-on-severity`, `--require-controls-verified` and `--json` adjust or format the answer. A flag that is not passed leaves that field of the file's policy alone, and `--require-controls-verified=false` lifts a requirement the file's policy sets; every blocker is printed with its code and record id. An exported file carries the organization's active risk model, so scores are read against the same score ladder as the stored model's gate (a file without it is read against the built-in DREAD ladder), and `--fail-on-level` is the portable control — `--fail-on-score` is a numeric floor for callers that want one)
- `rule test`
- `rule simulate`
- `attack extract` (STIX 2.1 file → slim Enterprise JSON; no network)
- `plugin`
- `backup` (SQLite only; refuse with guidance when `DATABASE_URL` is Postgres)
- `restore` (SQLite only; refuse with guidance when `DATABASE_URL` is Postgres)

## CI mode
Headless commands read canonical JSON/YAML (or Markdown fenced / HTML `<pre>` wrappers) and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

`gate` uses the same codes as a policy check: `0` allowed, `1` blocked, `2` validation error, `3` runtime error. So a pipeline can gate a release with `threat-forge gate --model model.yaml` before it builds the image.

CLI uses the same application services as HTTP. Coverage, Navigator, SARIF finding import and export, and report PDF rendering stay on HTTP because the CLI has no tenant session and no stored report to render.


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
Domain → migration → application service → API/OpenAPI → hand-maintained or generated client → UI → tests → docs.

## No shortcuts
Do not bypass repository authorization, disable audit, write directly to DB from handlers, hardcode tenant IDs, store secrets, or make rules directly mutate formal Threats.


---

# SOURCE: `docs/25-roadmap.md`

# Roadmap

## v1
Professional threat modeling core: Canvas, architecture model, STRIDE/Core/Web/API/Cloud/Container rules, Threat Candidate review, Risk, Control/Verification, Evidence, Findings, remediation, validation, revision, audit, reports, CLI, REST/SSE, SQLite job system, plugins, single binary.

## v1.x
Risk scoring supports three methods side by side — DREAD (the default), CVSS v3.1, and the classic Likelihood × Impact matrix — chosen per risk model and recorded on every risk, so each method stores its own breakdown (five factors, the eight CVSS base metrics, or two axes) as the audit history behind its score, a risk model carries its own ladder, a definition that names no method is read as DREAD, and the release gate judges the band rather than a fixed number (`fail_on_risk_score` is now an optional caller-supplied floor). Delivered: taxonomy mappings, Enterprise ATT&CK catalog + Analyze mappings + coverage matrix + Navigator export (no automatic attack-path), TOTP MFA with recovery codes, single-binary container image and an enforced CI quality gate, and a 34-rule builtin corpus covering the OWASP API Security Top 10 (2023) items the authentication, authorization and mass-assignment rules did not reach, plus container/cloud hardening (root user, writable root filesystem, unpinned image, missing network policy). The builtin packs are pinned by a rule regression matrix (`tests/rules.rs`) that requires a positive and negative fixture, a seeded threat library and control, and a loadable pack for every rule. The compressed specification is generated by `scripts/generate_spec.py` and CI fails when it drifts from its sources. The treatment chain is now answerable: `GET /threat-models/{id}/treatment-coverage` derives each risk's mitigating controls through its parent threat and flags a `mitigate` treatment with nothing behind it, so the documented `Risk -> Treatment -> Control -> Verification` step is no longer implicit. Teams are settled as an organizational roster rather than a permission scope: the vestigial role on team membership is gone, the roster is listable and removable, adding a user from another organization is rejected, and a test re-checks a viewer's permissions after they join a team so membership can never silently grant anything. The OpenAPI document now covers every registered route (171 method/path pairs, up from 68) and a test keeps it from drifting from the router again. A threat can be recorded by hand (`generated_by=manual`) when it came from neither a rule nor the library, without fabricating a scenario, risk, finding, or remediation. The seeded taxonomy catalog now carries every CWE and OWASP key the builtin threat libraries copy, so every library item can actually be instantiated. Core records have a complete lifecycle: evidence, threats, scenarios, risks, controls, findings, and remediation tasks can be removed, with reference guards that refuse to cascade into other security conclusions and an evidence guard that refuses to leave a passed verification unbacked. Findings export as a SARIF 2.1.0 log (`GET /threat-models/{id}/findings/export`) that round-trips with the importer's fingerprints, and stored reports render to native PDF (`GET /reports/{id}/pdf`).

Remaining: OIDC, Microsoft TMT / IriusRisk adapters, and further rule depth. Delivered in 2.1.0: Threat Dragon + CycloneDX/SPDX SBOM adapters, live Jira/GitLab issue create when credentials are supplied, and four additional builtin rules. Delivered in 2.1.1: live Jira/GitLab issue update for linked findings/remediation, and Jira browse URLs for newly created issues. Delivered in 2.1.2: CycloneDX imports include nested components from both the root components list and metadata.component. Delivered in 2.1.6: Reimporting CycloneDX / SPDX SBOM components into an existing model now preserves stored asset classes and additional asset properties. Preview and commit share component matching, including pre-2.1.5 components without bom-ref, SPDXID, or purl. Legacy components with remapped database ids match by the same source format, component name and version when that match is unique; ambiguous components are not merged. Repeated component identities within one SBOM are merged on commit as in preview. Duplicates created by earlier imports are retained. Delivered in 2.1.5: CycloneDX / SPDX SBOM commit into an existing model is additive (preserves architecture, inventory, security, and identity; merges components by SBOM identity; retains components absent from a newer SBOM). Delivered in 2.1.4: Stored asset and data object classes and confidentiality, integrity, and availability levels are included in the canonical model used by analysis, exports, and revision snapshots. Imports and snapshot restores preserve these fields, and import previews show changes to them. Delivered in 2.1.3: Threat Dragon imports preserve native v2 data flows and threats from native v1 and v2 files.

Dropped: an S3-compatible storage backend (ADR-008). File evidence stays on the local filesystem.

## v2
Delivered in **2.0.0** (see `docs/28-v2-release.md`): local AI Agent (deterministic tool loop; optional OpenAI-compatible provider config remains operator-supplied), code-to-threat-model drafts from OpenAPI / Dockerfile / Kubernetes via import drafts, advanced Attack View with attack-path reasoning, in-product collaborative presence (SSE) alongside model lock/comments, and Jira/GitLab integration connectors with dry-run issue payloads and webhook intake. Live remote create still needs operator credentials at runtime.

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

## ADR-007: TOTP secrets are encrypted at rest, and enrolment fails closed
A TOTP shared secret must be recoverable to compute codes, so it cannot be a reference to an external secret store the way a webhook credential can. It is therefore stored as `base64(nonce || AES-256-GCM ciphertext)` under `THREAT_FORGE_ENCRYPTION_KEY`, which is read from the environment only. When the key is absent, enrolment is refused and `GET /auth/mfa` reports `available: false` — the platform will not fall back to storing a plaintext secret. Recovery codes are hashed with SHA-256, matching session-token handling, and are single-use.

## ADR-008: Filesystem is the only storage backend; StorageBackend stays a seam
Attachment bytes are written to `{THREAT_FORGE_HOME}/attachments/`. An S3-compatible backend was scoped and deliberately dropped: it would have added a network dependency to the single-binary story for the one feature that needs blob storage (file evidence, capped at 2 MiB), and the environment could not resolve the official AWS SDK. `StorageBackend` in `src/storage.rs` remains the single narrow interface (put/get) a future backend would implement, so the decision is reversible without touching callers. Backups consequently cover the database only; `attachments/` must be copied separately.

## ADR-009: OIDC is deferred until a maintained JWT library is available
OIDC was specified (per-organization providers, `user_identities` linking, PKCE, JWKS, RS256/ES256 only). It is deferred because the planned `jsonwebtoken` crate is unavailable in the build environment, and the alternative — hand-writing JWT parsing and `alg`/`exp`/`nonce`/`aud`/`iss` validation on top of `ring` — puts a classic authentication-bypass surface into a security product. Local password authentication plus TOTP remains the supported path until a maintained library can be added.


---

# SOURCE: `docs/27-release-gate.md`

# Release Gate

## Why
The platform already judged whether a model was in a releasable state, but only as report prose: the executive report counted open high risks and open high findings inline and rendered a sentence. Nothing could act on that judgement, no endpoint answered "may this release ship?", and a second caller would have had to re-implement the same threshold. `src/engines/gate.rs` owns the judgement now, so the report, the publish transition and the CLI cannot disagree.

## Policy
The policy is **stored on the model** (`gate_policy_json`), because the bar a release has to clear belongs to the model rather than to whoever is looking at it. `GET`/`PUT /threat-models/{id}/gate-policy` (`model.write` to change it) reads and writes it; `PUT` with `policy: null` clears it, putting the platform defaults back in force. A model that stores none reports `is_custom: false`, which is a different statement from "a policy that happens to equal the defaults". A stored policy is validated on write, so a severity the platform does not have cannot be stored and then silently pass every release.

`GatePolicy` carries:

- `fail_on_level` (default `high`): the lowest risk band that blocks. This is the **primary** control and the method-independent one: the band travels on each risk row from the active model's ladder, so a DREAD total (5–50), a CVSS base score (0.0–10.0), and a matrix product (1–25) are each judged by their own scale.
- `fail_on_risk_score` (no default): an optional numeric floor for callers that want one. The three scoring methods do not share a numeric scale, so a fixed number cannot be the platform default without passing weak risks on one method or blocking strong ones on another; the band is what the default decision uses.
- `fail_on_finding_severity` (default `high`): the lowest finding severity that blocks.
- `require_controls_verified` (default off): every control implementation must be `verified` or `not_applicable`.
- `fail_on_expired_acceptance` (default on): an `accepted` risk whose `accept_expires_at` has passed is open work again.

A policy naming a severity the platform does not have is rejected rather than silently passing everything. Bands are `info`, `low`, `medium`, `high`, `critical`.

## Decision
`evaluate(policy, risks, findings, controls, today)` is pure: the caller supplies the records and the date, so the engine has no database. It returns `GateDecision { allowed, posture, open_high_risks, open_high_findings, policy, blockers }`. Every blocker is reported, not just the first, and each carries a stable `code` plus the offending record id so an interface can offer to open it:

- `open_high_risk` — the risk is not one of `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, and its band reaches the threshold (or, when a caller set `fail_on_risk_score`, its score does).
- `open_high_finding` — the finding is `open`/`in_progress` at or above the severity threshold.
- `unverified_control` — only when `require_controls_verified` is set.
- `expired_acceptance` — the risk is `accepted` and its review date is before today.

`posture` is the same sentence the executive report printed, and `open_high_risks`/`open_high_findings` are the counts behind it, so a report renders the gate's answer instead of re-counting. Those counts are open risks and findings at `high` or above; when the policy is stricter and the gate blocks on a lower risk or finding, a score floor, or an unverified control while the counts leave the posture acceptable, the posture names that blocking work instead (`Elevated — risks that block release remain open`, `Elevated — controls remain unverified`, and combinations), so it never reads acceptable while release is blocked.

## Surfaces
- `GET /threat-models/{id}/release-gate` (`model.read`) answers with the decision, judged by the model's stored policy. Optional query parameters override individual fields for that one question (`fail_on_level`, `fail_on_risk_score`, `fail_on_finding_severity`, `require_controls_verified`, `fail_on_expired_acceptance`); an override starts from the stored policy, so naming one field cannot silently reset the others.
- `GET`/`PUT /threat-models/{id}/gate-policy` reads and writes that policy (`model.write`), and `PUT` with `policy: null` restores the platform defaults.
- `POST /threat-models/{id}/transition` to `published` runs referential validation first, then the gate under the model's own policy, and refuses the transition with every blocker named. Referential integrity alone was never a release judgement: a model with an open critical risk used to publish cleanly, and a stricter stored policy cannot be sidestepped by publishing instead of asking the gate.
- `threat-forge gate --model <file>` answers for a canonical model file, with `--fail-on-level`, `--fail-on-score`, `--fail-on-severity`, `--require-controls-verified` and `--json`, and exits `1` when blocked (the existing CI convention: `0` pass, `1` blocked, `2` validation error, `3` runtime error). An exported file carries the model's `gate_policy`, and file mode starts from it, the way an API query override starts from the stored policy; the flags then override individual fields, and a flag that is not passed leaves its field as the file has it (`--require-controls-verified` turns the requirement on, `--require-controls-verified=false` turns it off). A file without the field uses the platform defaults. The executive report rendered from such a file states the same bar. An exported file also carries the organization's active risk model as `risk_model`, so file mode reads risk bands from the same score ladder as the stored model's gate; a file without it (written before 2.0.28) is read against the built-in DREAD ladder.
- The executive report renders the decision the caller passes in; without one it evaluates the model's stored policy over the rows at hand, so the posture sentence and the gate cannot disagree, and it states the bar itself (`Blocks risks at …`) in a **Release Policy** section. `gate::policy_summary` renders that sentence, and the workspace's release policy panel renders the same wording on the client.
- Workspace shows a `release blocker` chip when the gate refuses, and each blocker in it opens the record it names: `subject_id` is the offending risk, finding, or control implementation's id, so the chip is a to-do list rather than prose to search for. A blocker code this build does not recognise is still shown, without a link. A **release policy** panel next to the analysis policy states the bar in one sentence and edits it, or restores the platform defaults. Its numeric floor is labelled with the unit the active model scores in — a DREAD total (5–50), a CVSS base score in tenths (98 is 9.8), or a Likelihood × Impact product — because the same number means a different thing on each scale.

## Testing
`src/engines/gate.rs` unit-tests each blocker, the settled-status exceptions, a band whose ladder marks a score `critical`, the configurable thresholds, expiry (including `fail_on_expired_acceptance: false` and a stray date on an open risk), and the policy validator. `tests/v1.rs` covers the endpoint on a clean and a blocked model, a policy query parameter, the rejected unknown severity, the publish transition refusing a model with an accepted candidate's risk, and the stored policy: a medium risk that the platform default lets through is blocked once the model stores a stricter bar, the publish transition refuses it too, a query override starts from the stored policy, an invalid severity is refused on write, and clearing the policy restores the defaults.


---

# SOURCE: `docs/28-v2-release.md`

> **2.1.6** fixes repeated SBOM imports. Reimporting CycloneDX / SPDX SBOM components into an existing model now preserves stored asset classes and additional asset properties. Preview and commit share component matching, including pre-2.1.5 components without bom-ref, SPDXID, or purl. Legacy components with remapped database ids match by the same source format, component name and version when that match is unique; ambiguous components are not merged. Repeated component identities within one SBOM are merged on commit as in preview. Duplicates created by earlier imports are retained.

> **2.1.5** fixes CycloneDX / SPDX SBOM import into an existing model. Committing an SBOM draft now adds components and keeps the model's architecture, data flows, trust boundaries, existing assets and data objects, security records, and name/description/environment/tags. Components match on SBOM identity (bom-ref / SPDXID, else purl, else parse-time component_uid), so omitted identifiers and remapped ids still deduplicate on reimport; user classification, CIA levels, and element links on matched components are preserved; an unrelated row that only shares an id is not overwritten; components previously imported but absent from a newer SBOM are retained. Import preview shows the same additive result. Empty models still receive the full SBOM draft as before. Pending SBOM drafts created before 2.1.5 commit with the additive behavior. Canonical JSON/YAML import, snapshot restore, and Threat Dragon import remain replacement.

> **2.1.4** fixes inventory persistence and analysis. Stored asset and data object classes and confidentiality, integrity, and availability levels are included in the canonical model used by analysis, exports, and revision snapshots. Imports and snapshot restores preserve these fields, and import previews show changes to them. Previously, these stored fields were omitted from the canonical model, so rule analysis could miss related threats and exporting or restoring a model discarded them. Existing stored values are used automatically; run analysis again to refresh candidates. Exports and snapshots created before 2.1.4 cannot recover the omitted fields.

> **2.1.3** fixes Threat Dragon imports: native v2 data flows (`source.cell` and `target.cell`) are preserved, as are native v1 cell properties and flow labels. Threats on elements, data flows, and trust boundaries are imported as reviewable candidates from both v1 cells and v2 `data.threats`. Previously imported models need to reimport the original file to recover omitted content. Imports still require human confirmation of the draft.

> **2.1.2** fixes CycloneDX imports: CycloneDX imports include nested components from both the root components list and metadata.component. Previously, nested components were silently omitted. Nested assets retain the source parent component name and `bom-ref`. The existing limit of 500 components applies across all levels, and imports still require human confirmation of the draft.

> **2.1.1** patches the 2.1.0 integrations gap: operators can update an already-linked Jira or GitLab issue from the current finding or remediation (title and description only; existing reference reused; credentials still resolved from THREAT_FORGE_SECRET_<REF>; legacy Jira REST self links remain updatable). Newly created Jira issues store the user-facing /browse/<key> URL. **2.1.0** was a minor capability release: OWASP Threat Dragon JSON and CycloneDX / SPDX JSON SBOM import stage through the existing import-draft → human review → commit path (Threat Dragon threats become reviewable candidates only — never accepted threats or invented evidence); Jira/GitLab connectors can create a remote issue when the operator has supplied the credential for `secret_ref` as `THREAT_FORGE_SECRET_<REF>`, and the resulting issue link is stored as a model reference on the finding or remediation (missing credentials keep dry-run and return a clear error); four new builtin rules deepen identity, web admin, API validation, and cloud egress coverage.
>
> **2.0.50** fixes inconsistent control sizes and alignment in the existing design language without changing business behavior. The workspace tool strip now always sits on its own row under the tabs; before the release-readiness badges loaded it was short enough to sit beside the tabs, so it jumped between rows and a slow load left it there. A button beside a labelled field, such as Dry-run on Administration → Integrations, was vertically centered against the label plus the control and sat about 12px too high; such rows now align their controls along the bottom edge. The Record risk form (Title, Threat, Scenario), the Add control form (Catalog control, Link threat), the Add requirement Title and Statement fields, and the Add remediation task fields (Finding, Title, Assignee, Due date) now use the shared uniform field widths, so fields on one row and stacked fields on a phone no longer mix browser-default 182px inputs with selects sized by their longest option. The two declarations of the compact table button height were merged into one. The kit buttons in the canvas palette (SDL, Web/API, Cloud, Services) were about 31px tall against 34px for the other palette buttons and now share that height.

> **2.0.49** continues the frontend detail and style review without changing business behavior. On a phone (about 420px) a long attack-path summary, a button that could not wrap, made the ATT&CK page wider than the panel, and the panel clips sideways overflow, so the right edge of the matrix and its scrollbar were cut off; below 860px the summary now wraps inside the panel and the whole matrix, including its scrollbar, is visible, while the matrix still scrolls sideways to every column. When the security requirements list was loading or failed to load, the coverage summary ("1 requirements, 0 verified…") still appeared above it because it comes from a separate request; the summary now appears only once the list has loaded. Between about 861px and 1100px the requirement row actions stayed on one line and pushed the table wider than its wrapper, so Verify, Evidence and Delete started off-screen; up to 1139px the actions now wrap inside the row and stay visible, and from 1140px they stay on one line as before.

> **2.0.48** continues the frontend detail and style review without changing business behavior. At phone widths (about 420px) the workspace tabs that pair a page with a details inspector (Review, Threats, Scenarios, Risks, Controls, Findings, Remediation) squeezed the page to a sliver, and the Assets tables (assets and data objects) and the ATT&CK matrix collapsed to zero height, so their rows could not be seen or scrolled to; below 860px the page now keeps its content height, the inspector follows below it, the panel scrolls, and the ATT&CK matrix stays a bounded grid that scrolls inside itself. Security requirements had no loading state and said "No security requirements yet." while loading or after a failed load; it now shows "Loading security requirements…" while loading, and only the error with Retry when the load failed. At about 420px the requirements table squeezed eight columns until words broke mid-word; it now keeps a readable minimum width and scrolls sideways inside its wrapper, table cells wrap between words rather than inside them, and the first column keeps room for a whole word so asset names such as "Customer records" no longer split. On desktop the requirement row actions wrapped with Evidence and Delete under Show on canvas, Edit, and Verify; they now stay on one line.

> **2.0.47** reviews the frontend and unifies details against the existing design language without changing business behavior. In the Findings Center, each queue (Candidates, Controls, Risks, Findings, Remediation) showed its empty message, such as "No findings match this filter.", underneath the loading row while the queue was still loading; the empty message now waits until loading finishes. In the workspace, the Reports, Revisions (revisions and snapshots), Assets (assets and data objects), and Libraries (threat library and control catalog) tables said "No … yet" while loading or after a failed load, and now show a loading row, or only the error with Retry when the load failed. The Evidence tab, which hid its table while loading, shows "Loading evidence…", and a filter that matches nothing says "No evidence matches this filter." instead of "No evidence yet." The Security requirements heading and lead paragraph, the Attack paths heading, and the Integrations subheadings (New connector, Connectors, Dry-run issue payload) now use the same serif display heading roles as the other tabs and admin sections; the requirements lead paragraph had been styled as a 22px heading. **Remove exception**, **Remove** on evidence, assets, and data objects, and **Remove** on a risk model now use the same danger button as the other delete and remove actions. The `btn-link` buttons that open a linked threat or control from a security requirement, or offer **Attach evidence** inside a sentence, had no style and rendered as full buttons; they now render as inline text links. The Candidates, Threats, Scenarios, and analysis Runs filter inputs gained accessible names, and the bare "Filter" placeholders now say what they filter. Asset and data object class options show "third party" instead of the stored `third_party`. One-off inline styles in the Access permission checklist, the Integrations dry-run payload, and AI Agent tool output moved to shared classes, the undefined `panel` class and an inline margin on Attack paths were removed, and the team member list shows the shared loading indicator. The Integrations section uses the shared larger vertical spacing between its description, new-connector form, connector list, and dry-run area.

> **2.0.46** completes the Remediation Tasks workflow in the workspace. The Remediation tab now has an **Add task** toolbar: choose a finding (listed with its severity), keep or edit the suggested title `Remediate <finding>`, and optionally set an assignee and a due date; a model with no findings yet shows a hint and keeps creation disabled. Creating a task selects it and refreshes the task list, the dashboard, and the release gate. The task detail keeps the shared inspector's single **Remove remediation** button, which now also refreshes the dashboard along with the task list and the release gate and clears the selection; saving a task now also refreshes the release gate. A status filter above the task list narrows it to `open`, `in_progress`, `done`, or `cancelled` tasks, and an `open` or `in_progress` task whose due date is before today is marked **Overdue**. A finding detail keeps **Open remediation task** and adds **View in Remediation**, which opens the Remediation tab with that finding already chosen in the Add task toolbar, its suggested title filled in when the title is blank, and the finding's existing task selected when it has one. A threat detail no longer loses unsaved status or taxonomy edits when the architecture is refetched in the background.

> **2.0.45** closes the Risk → Treatment → Control → Verification Evidence loop in the workspace and fixes three canvas and element-picker edge cases from 2.0.44. A risk detail whose risk is linked to a threat, directly or through its scenario, now offers **Add control for this threat**, which opens the Controls tab with that threat already chosen in the **Link threat** field of the Add control toolbar. A control detail offers **Attach evidence**, which opens the Evidence tab with the Add evidence form already related to that control; when the catalog control requires evidence and none is linked yet, the button sits beside the "Pass requires evidence linked to this control." notice so the blocked pass can be unblocked in place. The requirement verification prompt's evidence shortcut is now labelled **Attach evidence** as well and still opens the Evidence tab related to that requirement. Recording a control verification now also refreshes the model's risks and security requirements, so a `mitigate` risk that the server closed because every linked control is verified shows its new status on the Risks tab without a reload. The canvas selection remembered for the threat forms is now tied to the model it was made in, and a manual threat or Threat library element picker that the analyst changed is reset when another model is opened, so element ids never carry over between models. Returning to the canvas and clicking empty space, or pressing Escape, clears the remembered selection even when the canvas was reopened with nothing selected locally. A threat detail drops links to architecture elements that were deleted after the threat was linked, says how many were removed, and leaves them out when the threat is saved, so the save is no longer refused.

> **2.0.44** connects manual threats and Threat Library threats to the architecture canvas, threat scenarios, and risk scoring. The manual threat form on the Threats tab and the Threat library's **Add to model** flow now pick affected architecture elements by name from a checkbox list, the same control the requirement editor uses, instead of the library flow asking for comma-separated raw element ids; both start with the elements currently selected on the canvas when those are architecture elements of the model, so a recorded threat shows up in the canvas markers and offers **Show on canvas**. `PATCH /api/v1/threats/{id}` accepts optional `affected_element_ids` in addition to `status` and `taxonomy`: when present, every non-empty id must belong to the threat's own model (`400` for an unknown or cross-model element, and nothing in the request is written), duplicates and blanks are dropped, and the list replaces the stored links, with an empty list unlinking every element; when omitted, the stored links stay as they are. A patch that names none of `status`, `taxonomy`, or `affected_element_ids` is still refused. The threat detail lets an analyst link and unlink architecture elements by name and saves them with **Save threat**. Because a manual threat deliberately creates no scenario or risk, the threat detail now offers **Score risk for this threat**, which opens the Risks tab with that threat selected in the new-risk form and names the risk after the threat unless a title was already typed, and **Add scenario**, which opens the Scenarios tab with that threat selected. Recording or saving a threat refreshes the threat list, the re-model advice, and the release gate.

> **2.0.43** completes the Security Requirements (`SR-###`) end-to-end workflow across the backend and workspace UI. Accepting a threat candidate that recommends a catalog control now looks up that control in the `controls` catalog (preferring an organization-specific entry over a built-in global entry) and populates the generated requirement's `title` with the catalog control name, `statement` with the catalog `objective` (falling back to the existing recommendation wording when no catalog entry exists), and `verification_procedure` with the catalog's verification procedure instead of storing a bare control ID. `PATCH /api/v1/security-requirements/{id}` also allows clearing optional fields (`rationale`, `threat_id`, `control_implementation_id`, `verification_method`, `verification_procedure`) when sent as empty strings while keeping omitted fields unchanged. In the workspace Requirements tab, each requirement row now supports inline editing of `title`, `statement`, `rationale`, `priority`, linked threat and control, architecture elements (multi-select by element name), `verification_method`, and `verification_procedure`; an inline verification form that records `result` (`pass`, `partial`, `fail`), `method` (defaulting to the requirement's method), `procedure` (defaulting to the requirement's procedure), and `notes` with an inline evidence link prompt when `pass` is blocked; and a **Show on canvas** action for requirements linked to architecture elements.

> **2.0.42** makes release readiness visible across the model's active lifecycle instead of only once it is approved. The workspace now asks `GET /threat-models/{id}/release-gate` for `draft`, `in_review`, `approved`, and `published` models (not `archived`) and shows a readiness badge in the header whose wording follows the lifecycle state: a `draft` or `in_review` model reads the gate as advice (`1 item would block publish` / `N items would block publish`, or `Ready for publish gate`) in a neutral tone; an `approved` model keeps the release decision (`1 release blocker` / `N release blockers`, or `Release ready`); and a `published` model that no longer meets the gate is marked as drift (`Published · 1 gate blocker` / `Published · N gate blockers`, with the note "Published, but no longer meets the release gate"), or `Release gate: passing` while it still does. Opening the badge lists every blocker, and each one still jumps to the record it names; the list, and the menu of a passing badge, ends with a **Release policy** action that opens the Runs view and scrolls to and focuses the release policy panel, so the bar a release has to clear is no longer only reachable through More → Runs. The earlier lifecycle transitions are not disabled by items that would block publishing later; only the publish step is. The release gate is now refreshed after candidate review (single, bulk, and severity or assignee edits), control verification, control status, link, create, and delete, finding status changes and SARIF import, evidence create, delete, and link, risk create, rescore, override, treat, status, and delete, rule exception create, edit, and delete, architecture save, example load, import draft commit, template apply, snapshot restore, lifecycle transitions, and Analyze, and the re-model advice is refreshed after architecture save, example load, import draft commit, template apply, snapshot restore, Analyze, and threat, scenario, asset, and data-object changes.

> **2.0.41** closes a lifecycle approval and release-gate bypass in snapshot restore (`POST /api/v1/snapshots/{id}/restore`). Previously, `restore_snapshot` called `import_model(..., true)` and `apply_imported_status` wrote any valid lifecycle status with only `model.write`, letting a member without `model.approve` move a model back into `approved` or `published` by restoring an older snapshot, and letting a `published` snapshot restore without checking validation or the release gate. Before any database writes occur, snapshot restore now requires `model.approve` (`403`) whenever the snapshot's normalized status is `approved` or `published` and differs from the model's current status, and evaluates referential validation and the release gate against the snapshot's canonical content (using the snapshot's `gate_policy` or the model's effective gate policy when omitted, and the organization's current default risk model) whenever the snapshot's target status is `published`, refusing with `400` and naming the blockers if any remain. Restoring to `draft`, `in_review`, or `archived` continues to work with `model.write`.

> **2.0.40** closes a `risk.override` permission bypass and risk-status validation gap across file import, draft commit, template apply, and snapshot restore. Direct risk endpoints (`POST /risks/{id}/treat` with `strategy: "accept"`, `PATCH /risks/{id}/status` with `status: "accepted"`, and `POST /risks/{id}/override`) all require `risk.override`, but `apply_imported_security` only relied on `model.write` and wrote any string as a risk status without checking `RISK_STATUSES`. Imported risk statuses are now validated against the nine lifecycle statuses (`open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`) before any database write, returning `400` on unknown values in both draft creation (`POST /threat-models/{id}/import`) and apply/commit paths. Before `commit_import_draft` or `import_model` (used by snapshot restore and template apply) writes architecture or security rows, a caller without `risk.override` is refused with `403` (leaving the model, architecture, risks, and treatments untouched) if the payload would set a risk to `accepted` that is not already `accepted` on the target model, add/change/remove a risk score override (`override_score`, `override_breakdown`, or `override_reason`), or add/remove/alter an `accept` treatment or its `accept_expires_at` review date. Re-importing an export whose existing acceptances, `accept` treatments, and score overrides are unchanged still succeeds for members editing unrelated architecture or metadata, and callers with `risk.override` keep full round-trip import and snapshot restore.

> **2.0.39** closes a lifecycle bypass in `PATCH /threat-models/{id}`. That endpoint needs only `model.write` and wrote a requested `status` straight into the model, so a member without `model.approve` could set a model to `approved` or `published` without going through `POST /threat-models/{id}/transition`, skipping the allowed transition graph, the `model.approve` check, approval recording, and the validation and release gate that guard publishing, and it accepted any string, such as `shipped-lol`, as a status. `PATCH /threat-models/{id}` now refuses a `status` that differs from the model's current status with 400 and tells the caller to use `POST /threat-models/{id}/transition`; nothing in the request is written, so `status`, `approved_by`, `approved_at`, and the other fields stay as they were. The comparison is exact, so a status with surrounding whitespace is refused too. A PATCH that omits `status`, or sends the current status unchanged, still updates name, description, environment, tags, and profile as before, so clients that echo the whole model back keep working. The transition endpoint is unchanged.

> **2.0.38** makes the technical and executive reports rendered from a model file name the latest analysis run and its rule pack, the same values the stored reports name, when the export carries them. A stored technical report of an analyzed model lists the latest analysis run id and the rule pack that run recorded; the executive report's analysis snapshot names the same pair. Export and revision snapshots did not carry those values, so `threat-forge report` printed `n/a` for both even when the export came from a model that had just been analyzed, and the file report disagreed with the stored report of the same model. Candidate `rule_pack_version` and the modeling kit are not reliable substitutes: after changing the kit and analyzing again, candidates can keep older pack versions, and changing the kit without analyzing leaves the stored report on the previous run's pack. Export and revision snapshots now carry optional `analysis: { id, rule_pack_version }` from the same latest-run rule the stored report uses (`ORDER BY created_at DESC`), and the file technical and executive reports print those values when the field is present. A file without the field — never analyzed, or written before 2.0.38 — still prints `n/a`. Import, draft commit, and snapshot restore do not write analysis runs back. Stored reports and Analyze are unchanged.

> **2.0.37** makes the technical report rendered from a model file cite the evidence each control's catalog entry asks for, the same requirement the stored technical report cites. The control catalog records, for each built-in control, the evidence that shows the control is in place, for example `Record the login challenge (IdP config, screenshot, or policy) that proves the interface rejects unauthenticated callers.` for `authentication-required`. The stored technical report prints that text on the control's line in the Controls and Verification section as `required: ...`, so a reviewer reading the report sees what evidence to attach or check. The technical report rendered from a file by `threat-forge report` built its control lines without the catalog, so the same control was listed without its requirement, and the file report of an export disagreed with the stored technical report of the same model. The built-in catalog is the same for every organization, so the file technical report now reads the requirement from it and prints it on each control line the way the stored report does. A control whose catalog entry has no requirement, or that is not in the built-in catalog, still shows no requirement. Stored reports, the control catalog, and import are unchanged.

> **2.0.36** makes the stored release decision of an imported model read an acceptance review date from the latest treatment in the file, the same treatment the file release gate reads. An export lists a risk's treatments oldest first but does not carry their times, and import wrote every imported treatment with the import time as its `created_at`. The stored release gate, the Risks inbox, dashboard `open_risks`, search, and the risk list read the review date from the latest treatment, ordered by `created_at` and then by id, but with equal times that order is decided by the ids. A risk that was accepted until a date that has passed and later accepted again without an end date is settled, and the file release gate of its export allows release, but when the file's treatment ids did not sort in time order, for example ids written by a person or another tool, the imported model read the earlier acceptance as the latest treatment: the stored release gate blocked release over an expired acceptance, the risk showed the earlier review date, and the risk returned to the Risks inbox, while the file gate of the same export allowed release. Import, draft commit, snapshot restore, and template apply now keep the file order of treatments, the way 2.0.34 kept the order of verifications: the last treatment in the file gets the import time, and each earlier one is written 1 ms before the next, so the latest treatment after import is the last one the file lists. The times of imported treatments are therefore the import time or a few milliseconds before it, not the time the treatment was originally recorded, which the file does not carry. A treatment recorded after the import is later than all of them. Scoring, file reports, and the file gate are unchanged.

> **2.0.35** makes the technical report rendered from a model file name the total a re-scored risk was first recorded with, the same first total the stored technical report names. A risk can be re-scored, for example when the organization switches its default risk model from DREAD to CVSS v3.1, and the platform keeps the total it was first scored with. Export and revision snapshots carry that history as `original_scoring_method`, `original_breakdown`, and `original_score`, and import writes it back, and the stored technical report prints it on the risk line as `(first scored dread 30)`, so a reader comparing releases can see that the current figure was reached from another one. The technical report rendered from a file by `threat-forge report` built its risk rows without that history, so a re-scored risk was listed with only its current score, and the file report of an export disagreed with the stored technical report of the same model and with the stored technical report after importing that export. The file technical report now reads the first total and its method from the file, taking the method from the original breakdown when the file carries one, the way import stores it, so each re-scored risk names the same first total. A risk that was never re-scored still shows no first total. Stored reports, scoring, the release gate, and import are unchanged.

> **2.0.34** makes the stored technical report of an imported model show each control's latest verification, the same verification it showed before the model was exported. An export lists verifications oldest first but does not carry their times, and import wrote every imported verification with the import time as its `created_at`. The stored technical report reads a model's verifications newest first and prints the first one it finds for a control, and the verification history lists them oldest first, but with equal times that order is not decided by time. A control whose first check failed and whose retest passed was listed as verified with verification fail in the stored technical report after import, while the stored technical report before export and the file technical report of the export both listed verification pass. Import, draft commit, and snapshot restore now keep the file order: the last verification in the file gets the import time, and each earlier one is written 1 ms before the next, so the stored technical report, the verification history, and a later re-export follow the order the file lists. The times of imported verifications are therefore the import time or a few milliseconds before it, not the time the verification was originally recorded, which the file does not carry. A verification recorded after the import is later than all of them. Scoring, gate decisions, and file reports are unchanged.

> **2.0.33** makes the technical report rendered from a model file show the latest verification recorded for each control, the same verification the stored technical report shows. The stored technical report reads a model's verifications newest first and prints the first one it finds for a control, so a control that was verified again shows its latest result. An export lists verifications oldest first, and the file technical report read them in that order, so it printed the first one it found: the earliest verification. A control whose first check failed and whose retest passed was listed as verified with verification fail in threat-forge report on the export, while the stored technical report of the same model listed verification pass; a control whose later check failed could likewise show an earlier pass. The file technical report now reads the file's verifications newest first, so each control shows its latest verification result and notes. Stored reports, the release gate, and import are unchanged.

> **2.0.32** makes `threat-forge analyze` on a model file run the rule packs of the modeling kit the file carries, the same packs a stored Analyze run selects from the model's profile. Export and revision snapshots carry the model's kit as `profile`, and import writes it back, but file analysis ignored it and ran the full builtin pack. A CI job that ran `threat-forge analyze --model` on an exported model whose kit is `sdl` therefore printed hits from the `api` and `cloud` packs, such as `api.missing-authentication` and `cloud.unencrypted-data-store`, and exited 1 (findings), while a stored Analyze run of the same model never proposed those candidates because the `sdl` kit runs only the core, stride, identity, and attack packs. A `web-api` model likewise saw `cloud` hits it would never record. File analysis now reads the kit name the file carries and selects packs the way the stored run does: `sdl`, `web-api`, `cloud`, and `microservice` run their own packs, the aliases `cloud-native` and `services` select the same packs as `cloud` and `microservice`, which is how import stores them, and a file without a kit, or with a null kit name, still runs the full builtin pack. Rule exceptions in the file are still skipped as of 2.0.31. Stored analysis, validation, and reports are unchanged.

> **2.0.31** makes `threat-forge analyze` on a model file skip a rule that has an active rule exception in that file, the same way a stored Analyze run skips a rule with an active rule exception on the model. Export and revision snapshots carry the model's rule exceptions, and since 2.0.22 the technical report rendered from a file lists only the active ones, but file analysis ignored them and printed every rule hit. A CI job that ran `threat-forge analyze --model` on an exported model therefore printed candidates the stored model had excepted and exited 1 (findings) even when every hit was excepted, while the same file's technical report listed those exceptions as in force. File analysis now drops a hit whose rule has an active exception in the file, judged with the same expiry rule as the stored run and the file technical report: no expiry or a blank one never expires, a `YYYY-MM-DD` date holds through that UTC day, and a timestamp holds while it is after now. An expired exception no longer skips its rule. When every hit is skipped, analyze prints nothing and exits 0. Stored analysis, validation, and reports are unchanged.

> **2.0.30** makes the stored technical report name the risk model that applies now, the same one the file technical report of an export names. Since 2.0.29 a stored technical report of an analyzed model named the risk model label its latest analysis run recorded, which is the organization's default at the time of that run, while export and revision snapshots carry the organization's current default label as `risk_model_version`. When the organization changed its default risk model, or renamed it, after the latest analysis, the two reports of the same model named different risk models: a model analyzed on a Likelihood x Impact matrix and later moved to CVSS v3.1 printed `Risk Model: Org matrix@1.0.0` in the stored technical report and `Risk Model: CVSS v3.1 base@1.0.0` in `threat-forge report --kind technical` rendered from its export. The risks in the report are banded, and the release gate decides, on the current default's ladder, so the recorded label named a model that no longer applied. A stored technical report, in Markdown and HTML, now names the organization's current default risk model label whether or not the model was analyzed, so it agrees with the file technical report. Analysis runs still record the default label at the time of the run. Scoring, gate decisions, and executive posture are unchanged.

> **2.0.29** makes the technical report name the risk model that applies instead of always printing `DREAD@1.0.0`. The technical report's Analysis section lists a Risk Model, and analysis runs record the organization's default risk model label, such as `Compact DREAD@1.0.0` or the label of an organization Likelihood x Impact matrix or CVSS v3.1 model, but the report wrote `DREAD@1.0.0` whatever that label was. A stored technical report now names the label its latest analysis run recorded; a model that was never analyzed, or whose latest run recorded no label, names the organization's current default risk model label. `threat-forge report --kind technical` renders from a model file, which has no analysis run. Export and revision snapshots now carry the organization's default risk model label as `risk_model_version`, beside the `risk_model` definition 2.0.28 added, and the file technical report names that label, so it agrees with the stored report. A file written by 2.0.28 carries the definition but no label, so the report names the definition's method (`DREAD`, `CVSS v3.1`, or `Likelihood x Impact`) rather than claiming DREAD for a matrix or CVSS model. A file written before 2.0.28 carries no risk model and may have come from an organization on any model, so the report prints `Risk Model: n/a` rather than inventing a model name. Import and snapshot restore do not write `risk_model_version` back, because the risk model belongs to the organization rather than to one model. Scoring, gate decisions, and executive posture are unchanged.

> **2.0.28** makes the file release gate and the executive report read risk bands from the same score ladder as the stored model's release gate. A risk's band is computed from its score against the organization's active risk model, and an organization can make a Likelihood x Impact matrix, CVSS v3.1, or a model with its own bands the default. Export and revision snapshots did not carry that risk model, so `threat-forge gate` and the executive report rendered from an exported file read every score against the built-in DREAD ladder. On the default 5x5 matrix a score of 12 is high, but on the DREAD ladder it is low, so the stored gate refused release over an open matrix risk while the file gate printed "Acceptable pending remaining treatments" and `release gate: allowed` and exited 0, and the file executive report said the same and counted no open high risk. A CI job using the file gate could pass a release the model blocks. The stored executive report also labelled its Top Risks on the DREAD ladder, so it could list a risk as low under a posture of "Elevated — high risks remain open". Export and revision snapshots now include `risk_model`, the active risk model definition. The file gate and the executive report rendered from the file band scores with it, and the stored executive report labels Top Risks with the organization's active risk model. A file written before 2.0.28 carries no risk model and is still read against the built-in DREAD ladder. Import and snapshot restore do not write the risk model back, because it belongs to the organization rather than to one model, so importing a file does not change how the organization reads scores.

> **2.0.27** keeps the release gate posture from calling a model acceptable while the gate blocks release under a policy stricter than the defaults. The posture sentence counted open risks and open findings at `high` or above and did not look at controls, which matches the default bar, but a model can store a stricter release policy. With `fail_on_level` or `fail_on_finding_severity` at `medium`, a numeric `fail_on_risk_score`, or `require_controls_verified`, the gate could refuse release over an open medium risk, an open medium finding, a risk at the score floor, or an unverified control while the posture still read "Acceptable pending remaining treatments". The first line of `threat-forge gate` is that posture, printed just above the blockers and `release gate: blocked`, and the executive report, stored or rendered from an exported file, prints it as its Security Posture, so a security engineer or a reader of the report could take a blocked release for an acceptable one. When the gate has blockers and the high-or-above counts would leave the posture acceptable, the posture now names the blocking work: "Elevated — risks that block release remain open", "Elevated — findings that block release remain open", both together, "Elevated — controls remain unverified", or the blocking risks or findings together with unverified controls. The wording does not call that work high, because it can be medium or lower. A posture that is already elevated, including for expired acceptances and candidates awaiting review, does not change, and neither does an acceptable posture when the gate allows release. The `open_high_risks` and `open_high_findings` counts, the blockers, and the release decision itself do not change.

> **2.0.26** makes `threat-forge gate` keep the control-verification requirement of the release policy an exported file carries. 2.0.24 made file mode start from the file's `gate_policy`, the way an API query override starts from the stored policy, and let each flag override one field. `--require-controls-verified` is a switch, though, and the CLI wrote it into the policy on every run, so a run without the flag set `require_controls_verified` to false. A file whose model policy requires every control to be verified or not applicable was therefore judged without that requirement: `threat-forge gate` printed `release gate: allowed` and exited `0` for a model whose stored release gate and publish transition refuse release over an unverified control, and a CI job using the file gate could pass a release the model blocks. The flag now overrides that field only when it is passed. Without it, the file's own policy decides, so the file gate gives the same answer as the stored model's gate. Passing `--require-controls-verified` still turns the requirement on for that one question, and `--require-controls-verified=false` turns it off for that one question. A file without `gate_policy` still uses the platform defaults, where the requirement is off.

> **2.0.25** makes the model Risks tab's "only the ones blocking the release" view judge by the model's own release policy. The release policy is stored on the model, and the release gate, the publish transition, and the executive report judge the model by it, but the blocking view and its count always used the platform defaults: open rows at `high` or above, plus an accepted risk whose review date has passed. A model whose policy blocks from `medium`, names `info`, sets a numeric `fail_on_risk_score`, blocks only from `critical`, or turns off blocking expired acceptances therefore saw a blocking view that disagreed with its own gate, and a security engineer narrowing the table to what blocks the release could miss a risk the gate refuses or chase one it allows. The view and its count now apply the stored policy the way `gate::evaluate` does: an expired acceptance blocks whatever its band while the policy fails on expired acceptances, a settled risk never blocks otherwise, and an open risk blocks when its band reaches `fail_on_level` or its score reaches `fail_on_risk_score`. A model on the platform defaults sees the same view as before, and which risks the table lists without the filter does not change.

> **2.0.24** keeps a model's release policy through export, import, and snapshot restore. The release policy is stored on the model, and the release gate, the publish transition, and the executive report judge the model by it, but export and revision snapshots did not carry it. A copy made by importing an export was judged by the platform defaults instead of the source model's bar, and restoring a snapshot left whatever policy the model had now, so a stricter bar could be lost and a release the source model would refuse could pass. Export and revision snapshots now include `gate_policy`: the stored policy when the model has one of its own, or `null` when the platform defaults are in force. Import and snapshot restore write it back when the field is present, and `null` puts the defaults back. A file or older revision without the field leaves the stored policy alone, and a file naming a severity the platform does not have is refused. `threat-forge gate` on an exported file starts from the policy the file carries, and the executive report rendered from that file states the same bar as the stored model's report.

> **2.0.23** makes the model Risks tab's "only the ones blocking the release" view include an accepted risk whose review date has passed. The release gate refuses release over an expired acceptance, whatever the risk's band, and the Findings Center Risks queue, dashboard `open_risks`, and the technical report already treat it as open work. The Risks tab marks such a risk `accepted (expired …)`, but the blocking view counted only open rows at the gate's default `high` threshold and treated every `accepted` risk as settled, so an expired acceptance was left out of the view and its count, and a reviewer narrowing the table to what blocks the release could miss it. The view and its count now keep an accepted risk whose latest review date is before today (UTC), compared as text the way the gate compares it, at any band. An acceptance with no review date, or one whose review date is today or later, stays out of the view, and which risks the table lists without the filter does not change. Like the rest of that view, it reads the gate's default policy: a model policy that turns off blocking expired acceptances is not consulted.

> **2.0.22** makes the technical report rendered from a model file list the same rule exceptions as the stored technical report. The stored report lists only active rule exceptions, because an expired one no longer skips its rule, and the report documentation says expired exceptions are omitted. `threat-forge report` renders a technical report straight from a canonical model file, and it listed every rule exception in the file, so an expired exception appeared as `RULE — reason (expires 2020-01-01)`, as if it still skipped the rule. The file report now keeps a rule exception only while it is active, using the same rule as the stored report and the Review tab: a blank expiry never expires, a `YYYY-MM-DD` expiry stays active through that UTC day, and an RFC3339 expiry is active while it is still after now. An RFC3339 expiry with an offset is read in UTC before that check, the way import stores it. An expiry the import check would reject is compared as written. Active exceptions, including ones that never expire, are listed as before, and the file itself is not changed.

> **2.0.21** clears the earlier suppression reason when a candidate whose suppression has expired is accepted. Such a candidate is pending review again and keeps the stored suppression reason as the record of the earlier decision, and 2.0.20 cleared the earlier `suppression_expires_at` when it was accepted or rejected. Accepting it, though, left `suppression_reason` on the row, so the Review tab candidate detail still showed `Review reason: <earlier suppression reason>` on the accepted candidate. Reject already writes the rejection reason into `suppression_reason`, so a rejected candidate shows its own reason. Accept, singly and through `POST /candidates/bulk`, now sets `suppression_reason` to null in the same update that clears the expiry. A candidate can be accepted only while it is pending review, so the reason of an active suppression is never cleared, a reopened candidate that is still pending keeps the earlier reason, and suppressing it again records the new suppression's own reason. Which candidates can be reviewed does not change. Reports, search, and the Findings Center do not show a candidate's suppression reason. Model export does carry `suppression_reason`, so an accepted candidate no longer exports the earlier suppression reason. Rows already accepted with a leftover reason are not migrated, and the detail still shows that reason on them, because an import, draft commit, snapshot restore, or template apply can store an accepted candidate with a `suppression_reason`, and that stored value is kept as the file recorded it and stays visible.

> **2.0.20** clears the earlier suppression expiry when a candidate whose suppression has expired is accepted or rejected. Such a candidate is pending review again and keeps the stored suppression reason and `suppression_expires_at` as the record of the earlier decision, and it can then be accepted or rejected, singly or through `POST /candidates/bulk`. Those updates set the new status but left `suppression_expires_at` on the row, so the Review tab candidate detail could still show the old expiry beside the review reason, and since 2.0.19 it labelled that old expiry as expired. Accept and reject, singly and in bulk, now set `suppression_expires_at` to null in the same update. A candidate can be accepted or rejected only while it is pending review, so an expiry that still belongs to an active suppression is never cleared, and suppressing a reopened candidate again still records the new suppression's own expiry. Which candidates can be reviewed does not change. Rows already accepted or rejected with a leftover expiry are not migrated, because an import, draft commit, snapshot restore, or template apply can also store an accepted or rejected candidate with a suppression expiry, and that stored value is kept as the file recorded it. Instead, the Review tab candidate detail shows a suppression expiry only while the candidate is suppressed or pending review, so a leftover expiry on an accepted or rejected candidate is no longer shown as if it still described a suppression.

> **2.0.19** shows an expired candidate suppression as expired on the Review tab. When a suppression passes its `suppression_expires_at`, the candidate is pending review again and keeps the stored reason and expiry as the record of the earlier decision, but the candidate detail still read `· expires …` or `Suppression expires …`. The detail now reads `· expired … (earlier suppression no longer holds)` after the review reason, or `Suppression expired … (earlier suppression no longer holds)` when there is no reason, once the expiry has passed, in the style of the rule exception label `expired … (no longer skips the rule)`. The check follows the backend `suppression_has_expired` rule: a `YYYY-MM-DD` date expires when it is before today (UTC date) and stays active through that day, and an RFC3339 timestamp expires when it is at or before now. A suppression that is still active keeps `expires`. Which candidates are listed and their review status do not change. Search hits for candidates and the Findings Center Candidates queue show only the rule and status, not the suppression expiry, so they needed no change.

> **2.0.18** shows an expired acceptance as expired on the model Risks tab. The risk list and the risk inspector now read `accepted (expired …)` when the risk is accepted and the review date on its latest treatment has passed, the wording search, the Findings Center Risks queue, and the technical report already use; `GET /threat-models/{id}/risks` and the risk returned by treat, the status patch, override, and rescore now carry `accept_expires_at`, the review date on the latest treatment. In the treatment history, the review date on the latest treatment reads `· expired …` once that date is before today and the risk is still accepted, compared as text the way the release gate compares it. Only the latest treatment decides whether an acceptance has expired, so an older treatment row keeps `· expires …` as the review date that treatment recorded. Which risks and treatments are listed does not change, and a review date of today or later still reads as not expired.

> **2.0.17** checks the acceptance review date and shows an expired acceptance as expired outside the technical report. `POST /risks/{id}/treat` and `PATCH /risks/{id}/status` now check `accept_expires_at` the way suppression and rule exception expiry are checked: a `YYYY-MM-DD` date or an RFC3339 timestamp is accepted and kept as written, and anything else is rejected with 400 before a treatment is recorded. The value is not converted to UTC, because acceptance expiry compares the stored review date with today as text, so rewriting an RFC3339 timestamp with an offset could move it across a day boundary. Before this, an unrecognized review date such as `next year` was stored and never compared as past, so the acceptance could stay closed forever. Model import, import draft commit, snapshot restore, and template apply apply the same check to a treatment `accept_expires_at` and reject the file before anything is written. A search hit for a risk now reads `accepted (expired …)` when the risk is accepted and its latest review date has passed, the wording the technical report uses, and the Findings Center Risks queue shows the same label instead of `accepted`; each Risks queue row now carries `accept_expires_at`, the review date on the latest treatment. Which risks are listed does not change, and a review date of today or later still reads `accepted`.

> **2.0.16** keeps candidate suppression expiry through import the way 2.0.15 did for rule exceptions. Model import, import draft commit, snapshot restore, and template apply now check a candidate `suppression_expires_at` the same way `POST /candidates/{id}/suppress` does: a `YYYY-MM-DD` date is kept as written, an RFC3339 timestamp is stored in UTC, and anything else is rejected with 400 before the model is changed. Before this, an imported copy could store an expiry the suppress API would refuse, which never expires and keeps the candidate suppressed, or an RFC3339 expiry with an offset, which the pending-review SQL compares as text and can read differently from the Rust check.

> **2.0.15** makes rule exception expiry read the same in search and survive import unchanged in meaning. A search hit for a rule exception now says whether the exception has expired: an exception with an expiry still ahead shows `expires …`, and an expired one stays findable but is marked `expired … (no longer skips the rule)`, the same wording and the same date rule as the Review tab, where a `YYYY-MM-DD` expiry stays active through that UTC day and an RFC3339 expiry is expired at or before now. Model import, import draft commit, snapshot restore, and template apply now check a rule exception `expires_at` the same way `POST` and `PATCH /rule-exceptions` do: a `YYYY-MM-DD` date is kept as written, an RFC3339 timestamp is stored in UTC, and anything else is rejected with 400 before the model is changed, so an imported copy cannot carry an expiry the API would refuse or compare differently.

> **2.0.14** makes rule exceptions editable and accepts the same expiry formats as suppressions. A rule exception `expires_at` now accepts a `YYYY-MM-DD` date (valid through that UTC day) as well as an RFC3339 timestamp, and the Review tab asks for either, so a date typed the way the suppression and acceptance expiry fields ask for it is no longer rejected. `PATCH /rule-exceptions/{id}` changes the reason or expiry of an active or expired exception in place, and the Review tab offers Edit exception, so extending or correcting an exception no longer means deleting it and recording it again, which left the rule unskipped in between. An omitted field keeps its stored value, and `expires_at` set to null or blank makes the exception never expire. Recording a second exception for a rule that still has an active one still returns 409. The Review tab marks an expired exception as no longer skipping the rule.

> **2.0.13** keeps review visibility aligned across the technical report, rule exceptions, and the Review tab. An accepted risk whose review date has passed is listed as `status=accepted (expired …)` in the technical report, matching the release gate and the elevated executive posture. Recording a rule exception after the previous one for that rule has expired renews the expired row instead of returning 409. The Review tab sets and shows `suppression_expires_at` for suppress and bulk suppress, so the 2.0.11 expiry behaviour is reachable without the API or an import. Re-running Analyze refreshes stored evidence and explanation on a candidate whose suppression has expired, so the reviewer sees the current architecture rather than the earlier suppress window.

> **2.0.12** makes the release decision wait for candidate review: a threat candidate at or above the policy's `fail_on_level` (high by default) that is still waiting for review blocks the release gate and the publish transition, and the executive report posture reads "Elevated — threat candidates await review" instead of "Acceptable pending remaining treatments". A candidate whose suppression has expired is pending review again, so it blocks too; rejected, accepted, and still-suppressed candidates do not. Candidates below the bar stay review work without blocking. Model exports carry candidates, so the file gate and a copy made by import judge them the same way, and a `pending_candidate` blocker in the workspace opens the candidate on the Review tab.

> **2.0.11** treats a candidate suppression as a decision with a shelf life, the way rule exceptions and risk acceptances already are: once `suppression_expires_at` has passed, the candidate is pending review again. It returns to the Findings Center Candidates queue, counts in dashboard `open_candidates`, shows as `candidate` on the model Review tab, appears in candidate search and in the technical report's candidate list, and can be accepted, rejected, or suppressed again. A suppression with no expiry, or one whose expiry is still ahead, stays suppressed. Suppression expiry accepts a `YYYY-MM-DD` date (valid through that day) or an RFC3339 timestamp, and rejects anything else. Model exports keep the suppression expiry, so an imported copy behaves the same.

> **2.0.10** keeps acceptance review dates through model export, import, and snapshot restore: exported treatment records carry `accept_expires_at`, and import writes it back, so a copy or a restored snapshot of an expired acceptance stays in the Findings Center Risks queue and keeps blocking the release gate. The release gate posture and the executive report now count expired accepted high/critical risks as open, and an expired acceptance of any level no longer leaves the posture reading "Acceptable pending remaining treatments" while the gate blocks release.

> **2.0.9** reads an acceptance review date from the latest treatment recorded for the risk. Accepting an expired risk again without a review date now clears the earlier expiry, so the risk leaves the Findings Center Risks queue, stops counting in dashboard `open_risks`, and no longer blocks the release gate, matching the treatment history that shows the renewal with no end date.

> **2.0.8** aligns organization work counts with the Risks inbox and release gate: an accepted risk whose review date has passed counts in dashboard `open_risks`, so the Projects work hint cannot hide an expired acceptance.

> **2.0.7** closes the accept/reject/false-positive decision loop the same way mitigate already did: when a risk reaches a closed status, its accepted-candidate twin finding and unfinished remediation (`open` or `in_progress`) resolve so the Findings Center and release gate are not left stranded on tracking rows. Moving a closed risk back to open work reopens those twins.

> **2.0.6** keeps unfinished findings and remediation (`open` and `in_progress`) in the Findings Center queues and organization work counts, matching the release gate's definition of open work. Marking a task or finding in progress no longer drops it from the to-do list.

> **2.0.5** connects acceptance review dates in the Risks inspector (treat and status paths), shows the date on treatment history, and returns expired acceptances to the Findings Center Risks queue so it matches the release gate.

> **2.0.4** closes the mitigate verification loop: a later failed or partial verification, or an unsettled control change, reopens an already mitigated risk; parking a risk as treatment_planned auto-closes when mitigate/lifecycle controls are already settled; security requirements cannot be marked verified via PATCH (verify endpoint + evidence only); and the Requirements UI links threats/controls, search, evidence, and pass/fail verification.

> **2.0.3** closes mitigate risks once every linked control is settled (verified or not applicable), whichever comes first, and re-checks after a control is marked not applicable, deleted, or linked. It also lets a template or an exported model be applied to more than one threat model by giving colliding architecture ids fresh ids. **2.0.2** connects remaining business flows on top of 2.0.0: Findings Center **Risks** queue (with Projects work-hint deep links), technical reports include reasoned **Attack paths**, Administration → Access loads the permissions catalog for custom roles, and Integrations dry-run can pick findings/remediation from the inbox.

# Threat Forge 2.0.0

## Goal
Ship the roadmap **v2** capabilities as working, tested product behavior: AI Agent assistance that wraps deterministic engines, code-to-threat-model drafts, advanced Attack View with attack-path reasoning, in-product collaborative editing, and Jira/GitLab integration connectors. AI must enhance evidence-driven engineering; it must never invent evidence or replace the rule/candidate/review chain.

## In scope for 2.0.0

### 1. Attack-path reasoning (deterministic)
- Build a directed graph from the model's architecture (elements + flows + trust boundaries).
- Enumerate entry-to-asset paths (external entities / internet-exposed processes → data stores / assets).
- Annotate each hop with inferred ATT&CK techniques from element/flow properties and existing taxonomy mappings.
- Expose `GET /api/v1/threat-models/{id}/attack-paths` and surface paths in the Attack View.
- Paths are suggestions for review, not automatic Threats. No path creates a Threat without human acceptance.

### 2. Advanced Attack View
- Keep the Enterprise coverage matrix and Navigator export.
- Add path-linked highlighting: selecting a path highlights its techniques and architecture elements.
- Show path summary (entry, hops, target, technique keys) beside the matrix.
- Frontend: Attack panel lists paths and links cells to path membership.

### 3. Code-to-threat-model assistance
- Extend import so OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML produce a **canonical architecture draft** (elements, flows, boundaries) plus structured issues.
- Drafts still go through import_draft → human commit. Nothing becomes a Threat without review.
- After commit, callers may run Analyze; the agent can propose that step, not skip it.
- Formats that need live SaaS credentials stay out of scope.

### 4. AI Agent (evidence-enhancing)
- In-product agent sessions on a threat model: `POST /api/v1/threat-models/{id}/agent/sessions`, message turn API.
- Built-in **local** tool loop (no external network): `validate`, `analyze_summary`, `attack_paths`, `code_draft_preview`, `coverage_summary`. Tools call existing engines and return citations (rule ids, element ids, path ids).
- Optional OpenAI-compatible provider settings (base URL + API key **reference**, never plaintext secret storage beyond the existing secrets pattern). Without a configured provider, local mode remains fully usable.
- Agent output is advisory: it may create import drafts or comments; it must not auto-accept candidates or fabricate Evidence rows.

### 5. Collaborative editing (in-product)
- Presence over SSE: who is viewing/editing a model, last activity, optional cursor/selection hint.
- `GET /api/v1/threat-models/{id}/collab/events` (SSE) + heartbeat `POST .../collab/presence`.
- Soft awareness alongside existing model lock; lock remains the write gate when architecture is locked.
- Activity comments remain the durable collaboration log. No external CRDT service required.

### 6. Jira / GitLab integrations
- Organization-level integration connectors: type (`jira` | `gitlab`), base URL, auth secret **reference**, project/key mapping, enabled flag.
- Capabilities implemented in-repo: create/update issue **dry-run** payloads from findings/remediation tasks; inbound webhook receiver that records delivery audit events; export of linkable issue stubs.
- Live create and update against a real Jira/GitLab tenant resolve `secret_ref` from `THREAT_FORGE_SECRET_<REF>` at runtime (2.1.1). The secret is never persisted or logged; without it, dry-run remains and live actions return a clear validation error. Update only targets an issue already linked to that finding or remediation through the selected connector, reuses the existing reference, and changes title and description only. New Jira creates store the user-facing /browse/<key> URL; legacy REST self links remain updatable.

## Explicitly deferred (not required for 2.0.0)
| Item | Reason |
| --- | --- |
| OIDC | v1.x remainder; auth already has local + MFA. Orthogonal to v2 modeling features. |
| Further builtin rule depth | Continuous; 2.1.0 adds four rules (38 total) with the same fixture/library/control gate. |
| External format adapters beyond OpenAPI/Dockerfile/K8s/Threat Dragon/SBOM | Microsoft TMT and IriusRisk remain reserved. |
| S3 storage | Dropped in ADR-008. |
| Auto-accepting AI threats / invented evidence | Violates product principle. |
| Real-time CRDT co-editing of canvas geometry | Presence + lock + comments deliver collaboration without a new consistency model. |

## Release gate for labeling 2.0.0
1. Version `2.0.0` in `Cargo.toml` / lock / health or version endpoint if present.
2. Docs: this file + roadmap v2 marked delivered for the items above; `THREAT-FORGE-ENGINEERING-SPEC.md` regenerated.
3. Backend: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test` pass (machine permitting).
4. New behavior covered by unit/integration tests (paths, code import formats, agent local tools, presence, integration dry-run).
5. README research/AI-agent notice preserved.
6. No secrets, `.env`, or credentials committed.

## Non-negotiables (unchanged)
Tenant isolation on every tenant-owned query; CLI/HTTP share services; Evidence never invented; rules create candidates; humans accept Threats.

## Product surfaces (web UI)

2.0.0 is reachable from the product UI, not only the API:

- **ATT&CK** tab — coverage matrix and reasoned attack paths (path selection highlights techniques). Technical reports include a reasoned **Attack paths** section derived from the same engine (suggestions only — never auto-accepted threats).
- **Agent** tab — start/list sessions, send advisory messages, inspect tool results. Does not invent Evidence or accept candidates.
- **Activity** tab — comments plus live collaboration presence (heartbeat + SSE roster). Architecture lock remains the write gate; this is not CRDT co-editing. Peer edits refresh open model data.
- **Administration → Integrations** — list/create Jira/GitLab connectors (`secret_ref` only), dry-run issue payloads, and live create/update when the server has `THREAT_FORGE_SECRET_<REF>`.
- **Import** — file picker allows extensionless names such as `Dockerfile`; OpenAPI / Dockerfile / Kubernetes / Threat Dragon / CycloneDX / SPDX still go through import-draft → human commit.

