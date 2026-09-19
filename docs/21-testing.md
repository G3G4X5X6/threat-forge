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
