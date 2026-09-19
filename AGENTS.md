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
- OpenAPI is generated from Rust/utoipa and is the API contract. The frontend may use a hand-maintained client kept in sync with OpenAPI until codegen is wired.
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
AI Agent, code-to-threat-model generation, real-time collaborative editing, automatic attack-path reasoning, real Jira/GitLab integrations.

## Documentation
Documentation is code. Keep `docs/`, `schemas/`, `rules/`, migrations, API contract and examples synchronized.

`THREAT-MODELING-PLATFORM-ENGINEERING-SPEC.md` is generated verbatim from `AGENTS.md`, `README.md` and `docs/*.md`. Never hand-edit it: edit the source document, then run `python3 scripts/generate_spec.py`. CI runs `python3 scripts/generate_spec.py --check` and fails when it is stale.
