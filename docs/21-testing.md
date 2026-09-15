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
