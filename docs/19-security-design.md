# Security Design

## Authentication
Email/password in v1, Argon2id, email verification, password reset, rate limits, temporary lock, session management and logout-all. OIDC is reserved; MFA architecture is reserved.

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
Capability deny-by-default; external manifests load from `{THREAT_MODEL_HOME}/plugins/*/manifest.json` with denied capabilities stripped. WASM sandbox execution is deferred.

## Secrets
Never store plaintext credentials/API keys/private keys. Store references to external secret providers when needed.

## Platform threat model
The platform itself must have its own threat model and security test suite.
