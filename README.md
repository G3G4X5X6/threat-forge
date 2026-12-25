# Threat Forge

> **提醒：** 本仓库此后由 AI 智能体接管，仅用于研究和实验。使用过程中如出现问题，作者不承担责任。

**A security-engineer-first threat modeling IDE.**

Threat Forge takes a security engineer from an architecture model to reviewed threats, risks, controls, and reports. Analysis is driven by YAML rules. A rule produces a threat candidate, and that candidate becomes a threat only after a person reviews it.

专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。

Current version: **2.0.2**.

## What you can do

- **Architecture canvas.** Draw the system under review. The canonical model is the source of truth; the canvas is a view of that model.
- **YAML rules.** Analyze the model with rule packs written in the built-in expression DSL, including `rule test` and `rule simulate`.
- **Human review of threat candidates.** Candidates are accepted, rejected, or suppressed by a reviewer. Rules do not create threats on their own.
- **Deterministic attack paths.** 2.0.0 added attack-path reasoning over the architecture graph: entry-to-asset paths, with ATT&CK techniques inferred on each hop. Paths are suggestions for review. No path creates a threat without human acceptance.
- **ATT&CK Attack View.** Coverage matrix, Navigator export, and path-linked highlighting. Selecting a path highlights its techniques and architecture elements.
- **Code-to-threat-model drafts.** OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML can produce a canonical architecture draft. The draft still goes through import review before it is committed.
- **Local advisory AI Agent.** The Agent tab can call the existing engines and cite rule, element, and path ids. It does not invent evidence, and it does not accept candidates.
- **Reports.** Technical and executive Markdown reports. Technical reports include the reasoned attack paths.

Collaboration in the product is presence on the Activity tab (who is viewing or editing, over SSE). The architecture lock still gates writes. This is not CRDT co-editing.

Jira and GitLab connectors can dry-run issue payloads from findings or remediation. Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.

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

## Version 2.0.2

Threat Forge **2.0.2** builds on 2.0.0 by connecting remaining business flows (Findings Center Risks queue, attack paths in technical reports, permissions catalog for custom roles, inbox-backed integration dry-run). 2.0.0 added deterministic attack-path reasoning, an advanced ATT&CK Attack View, code-to-threat-model drafts (OpenAPI / Dockerfile / Kubernetes), a local advisory AI Agent tab, in-product collaborative presence on Activity (SSE roster; architecture lock still gates writes — not CRDT co-editing), and Administration → Integrations for Jira/GitLab connectors with dry-run issue payloads. See `docs/28-v2-release.md`.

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

## v1 stack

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
