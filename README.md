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
