# Security Design

## Authentication
Email/password in v1, Argon2id, email verification, reset, rate limits, temporary lock, session management and logout-all. OIDC is reserved; MFA architecture is reserved.

## Authorization
Permission-based RBAC with project-level overrides. Object-level authorization is mandatory.

## Tenant isolation
Every tenant-owned record has organization_id. Repository methods require tenant context. SQLite has no RLS dependency.

## Input security
Validate JSON/YAML, Markdown/HTML/PDF parsing, archive/file paths, URLs and MIME types. Protect against SSRF, path traversal, oversized files and malicious parser content.

## Web security
CSRF strategy, CSP, secure cookies where used, security headers, strict CORS, request size limits and rate limiting.

## Plugins
Capability deny-by-default; sandbox WASM; no implicit network/process/filesystem.

## Secrets
Never store plaintext credentials/API keys/private keys. Store references to external secret providers when needed.

## Platform threat model
The platform itself must have its own threat model and security test suite.
