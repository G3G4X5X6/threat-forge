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
9. Optional TOTP second factor with single-use recovery codes

## Two-factor authentication
Set `THREAT_MODEL_ENCRYPTION_KEY` to base64-encoded 32 random bytes to enable TOTP enrolment:

```bash
export THREAT_MODEL_ENCRYPTION_KEY="$(openssl rand -base64 32)"
```

Without it the product runs normally, but enrolment is refused rather than storing a plaintext
secret. The account menu has a Two-factor authentication panel; sign-in asks for a code or a
recovery code once a factor is confirmed.

## Docker
```bash
openssl rand -base64 32   # put this in THREAT_MODEL_ENCRYPTION_KEY
docker compose up --build # http://127.0.0.1:8080
```

The image embeds the frontend bundle, runs as a non-root user, and keeps `THREAT_MODEL_HOME` on a
named volume. No external database or middleware is required.

To verify the image rather than trust it, run `scripts/verify-image.sh`: it builds the image, then
requires it to migrate, answer `/api/v1/health`, serve the embedded UI, and report a non-root uid.
`python3 scripts/check_docker_context.py` checks offline that `.dockerignore` still keeps everything
the compile-time `include_str!` and rust-embed reads need.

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
- `docs/`: the engineering specification, one document per topic.
- `THREAT-MODELING-PLATFORM-ENGINEERING-SPEC.md`: **generated** verbatim from `AGENTS.md`, `README.md` and `docs/*.md`. Never hand-edit it — edit the source document and run `python3 scripts/generate_spec.py`. CI fails when it is stale.
- `scripts/`: repository tooling.
- `schemas/`: canonical JSON Schema and API/domain schemas.
- `rules/`: YAML rule packs (built-in expression DSL) and tests.
- `templates/`: report and model templates.
- `examples/`: sample threat models/rules.
- `migrations/`: SQLx migrations.
- `src/`: Rust application, engines, API and CLI.
- `web/`: React frontend.
- `AGENTS.md`: Coding Agent rules.
