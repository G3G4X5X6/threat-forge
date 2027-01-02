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

## v2 status (2.1.5)
Delivered in 2.1.5: CycloneDX / SPDX SBOM commit into an existing model is additive — existing architecture, data flows, trust boundaries, assets, data objects, security records, and model identity are preserved; components merge by SBOM identity (bom-ref / SPDXID, else purl, else component_uid) so remapped ids still deduplicate; user classification, CIA levels, and element links on matched components are kept; id-only collisions with unrelated rows do not overwrite; components absent from a newer SBOM are retained; import preview matches commit; empty models still take the full SBOM draft; pending pre-2.1.5 SBOM drafts commit additively; canonical JSON/YAML, snapshot restore, and Threat Dragon remain replacement. Delivered in 2.1.4: Stored asset and data object classes and confidentiality, integrity, and availability levels are included in the canonical model used by analysis, exports, and revision snapshots. Imports and snapshot restores preserve these fields, and import previews show changes to them. Delivered in 2.1.3: Threat Dragon imports preserve native v2 data flows and threats from native v1 and v2 files. Delivered in 2.1.2: CycloneDX imports include nested components from both the root components list and metadata.component. Delivered in 2.1.1: Jira/GitLab live issue update for an already-linked finding or remediation (title and description only; existing reference reused; legacy Jira REST links supported), and new Jira creates store the user-facing /browse/<key> URL instead of the REST self link. Delivered in 2.1.0: OWASP Threat Dragon JSON and CycloneDX / SPDX JSON SBOM import through the existing import-draft → human commit path (Threat Dragon threats become reviewable candidates only, never accepted threats or invented evidence); Jira/GitLab live issue create when the operator supplies the credential referenced by `secret_ref` via `THREAT_FORGE_SECRET_<REF>`, storing the resulting issue link as a model reference; four new builtin rules (`identity.missing-mfa`, `web.unauthenticated-admin-interface`, `api.missing-input-validation`, `cloud.unrestricted-egress`) with fixtures, library items, and controls. Delivered through 2.0.8: local AI Agent tool loop, code-to-threat-model drafts (OpenAPI/Dockerfile/Kubernetes), attack-path reasoning + advanced Attack View, in-product collaborative presence over SSE, Jira/GitLab connectors (dry-run + webhook audit), mitigate verification reopen/close loop, requirements UI, acceptance review dates that return expired acceptances to the Risks inbox and organization work counts, with the review date read from the latest acceptance decision so a renewal without a date clears an earlier expiry, with that review date carried through model export, import, and snapshot restore, and expired acceptances counted in the executive report posture and open high/critical count so they agree with the release gate, unfinished findings/remediation (`open` + `in_progress`) staying in Findings Center queues and org work counts, closed risks (accept/reject/false positive/mitigate/verified) clearing their accepted-candidate twin findings and unfinished remediation, and candidate suppressions past their `suppression_expires_at` returning to pending review in the Review tab, Candidates queue, dashboard counts, search, and reports. Delivered in 2.0.13: the technical report marks an accepted risk whose review date has passed as `accepted (expired …)` so it agrees with the release gate and executive posture; recording a rule exception renews an expired row for the same rule instead of returning 409; the Review tab sets and shows suppression expiry; and re-running Analyze refreshes stored evidence on a candidate whose suppression has expired. Delivered in 2.0.14: rule exception expiry accepts a `YYYY-MM-DD` date (valid through that UTC day) or an RFC3339 timestamp, and `PATCH /rule-exceptions/{id}` edits the reason or expiry of an active or expired exception in place from the Review tab. Delivered in 2.0.15: search results for rule exceptions say whether the exception has expired, the same way the Review tab does, and model import, draft commit, snapshot restore, and template apply check and normalize a rule exception expiry the same way the API does. Delivered in 2.0.16: model import, draft commit, snapshot restore, and template apply check and normalize a candidate suppression expiry the same way the suppress API does. Delivered in 2.0.17: accepting a risk through treat or the status patch, and model import, draft commit, snapshot restore, and template apply, check `accept_expires_at` and reject an unrecognized review date, keeping a valid value as written; search results and the Findings Center Risks queue mark an accepted risk whose review date has passed as `accepted (expired …)`. Delivered in 2.0.18: the model Risks tab marks an accepted risk whose review date has passed as `accepted (expired …)` in the risk list and the inspector, and the treatment history marks the review date on the latest treatment as expired once it has passed; an older treatment row keeps its recorded review date as history. Delivered in 2.0.19: the Review tab candidate detail marks a stored suppression expiry that has passed as expired and says the earlier suppression no longer holds, using the same date-only versus RFC3339 rule as the backend. Delivered in 2.0.20: accepting or rejecting a candidate whose suppression has expired, singly or in bulk, clears the earlier suppression expiry, and the Review tab candidate detail no longer shows a suppression expiry on an accepted or rejected candidate. Delivered in 2.0.21: accepting a candidate whose suppression has expired, singly or in bulk, clears the earlier suppression reason, so the Review tab candidate detail no longer shows it as the review reason of an accepted candidate. Delivered in 2.0.22: the technical report rendered from a model file by `threat-forge report` lists only active rule exceptions, the same as the stored technical report, so an expired exception is no longer listed as if it still skipped its rule. Delivered in 2.0.23: the model Risks tab's "only the ones blocking the release" view and its count include an accepted risk whose review date has passed, whatever its band, because the release gate refuses release over an expired acceptance. AI must enhance evidence-driven engineering — never invent Evidence or auto-accept Threat Candidates. Delivered in 2.0.24: export and revision snapshots carry the model's release policy (`gate_policy`, or `null` for the platform defaults), and import and snapshot restore write it back when the field is present, so a copy or a restored snapshot is judged by the same release bar; `threat-forge gate` and the executive report rendered from an exported file start from that policy. Delivered in 2.0.47: a frontend style and detail pass keeps the existing design language while making shared patterns consistent: Findings Center queues and the workspace Reports, Revisions, Assets, Evidence, and Libraries tables show a loading state instead of an empty message while data loads, and a failed load no longer reads as empty; Security requirements, Attack paths, and the Integrations subheadings use the shared display heading role, and the requirements lead paragraph is body copy; record removal (rule exceptions, evidence, assets, data objects, risk models) uses the shared danger button; `btn-link` renders as an inline text link; filter inputs on Candidates, Threats, Scenarios, and Runs name what they filter; asset class options read "third party" instead of `third_party`; and one-off inline styles in Administration and the AI Agent panel became shared classes.

## Still out of scope / deferred
OIDC, Microsoft Threat Modeling Tool / IriusRisk adapters, CRDT canvas co-editing, and SMTP outbox. Live Jira/GitLab create works when `THREAT_FORGE_SECRET_<REF>` is set for the connector `secret_ref`; otherwise dry-run remains available.

## Documentation
Documentation is code. Keep `docs/`, `schemas/`, `rules/`, migrations, API contract and examples synchronized.

`THREAT-FORGE-ENGINEERING-SPEC.md` is generated verbatim from `AGENTS.md`, `README.md` and `docs/*.md`. Never hand-edit it: edit the source document, then run `python3 scripts/generate_spec.py`. CI runs `python3 scripts/generate_spec.py --check` and fails when it is stale.
