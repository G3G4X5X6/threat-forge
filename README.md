# Threat Modeling Platform

专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。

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

## Runtime
A single Rust binary embeds the React frontend and runs HTTP, SSE, domain engines and persistent SQLite-backed jobs.

```bash
# backend
cargo run -- server --dev --bind 127.0.0.1:8080

# frontend (dev)
cd web && npm install && npm run dev

# production image of the UI, then one binary
cd web && npm install && npm run build
cargo run --release -- server
```

Data directory defaults to `./.threat-model-home` or `$THREAT_MODEL_HOME`.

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
Rust + Axum + Tokio + SQLx + SQLite + React/TypeScript/Vite + XYFlow + utoipa + SSE.

## Repository layout
- `docs/`: compressed engineering specification.
- `schemas/`: canonical JSON Schema and API/domain schemas.
- `rules/`: YAML rule packs (built-in expression DSL) and tests.
- `templates/`: report and model templates.
- `examples/`: sample threat models/rules.
- `migrations/`: SQLx migrations.
- `src/`: Rust application, engines, API and CLI.
- `web/`: React frontend.
- `AGENTS.md`: Coding Agent rules.
