# Security

## Authentication

Email and password authentication uses Argon2id. The product also has email verification, password reset, rate limits, temporary lock, session management, and logout-all. OIDC is reserved.

TOTP second factor (RFC 6238) is available on the password path. A challenge expires after 5 minutes and is burned after 5 wrong codes. Codes are accepted within one time step so clock drift does not lock a user out.

The shared secret is stored encrypted under `THREAT_FORGE_ENCRYPTION_KEY`. When that key is absent, enrolment is refused instead of storing a plaintext secret. Recovery codes are stored as hashes and are single-use.

## Authorization

Authorization is permission-based RBAC with project-level and model-level overrides. Object-level authorization is mandatory.

## Tenant isolation

Every tenant-owned record has an organization id. Repository methods require tenant context.

## Input security

JSON, YAML, Markdown, HTML, and PDF parsing, archive and file paths, URLs, and MIME types are validated. The design protects against SSRF, path traversal, oversized files, and malicious parser content. URL fetch on import is deferred.

## Web security

Responses set a Content-Security-Policy with `default-src 'self'` and `frame-ancestors 'none'`, plus `X-Content-Type-Options`, `X-Frame-Options`, and `Referrer-Policy`. The product also uses CSRF strategy, secure cookies where used, strict CORS, request size limits, and rate limiting.

## Plugins

Plugin capabilities are denied by default: model read, model write, evidence write, finding write, filesystem, network, and process. A plugin cannot directly access the database, filesystem, network, or process unless explicitly granted.

Built-in and declarative rules are preferred. External plugins are optional.
