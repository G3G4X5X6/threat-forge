# Architecture Decision Records

## ADR-001: Rust backend
Rust provides a strong single-binary deployment story, memory safety and a suitable ecosystem for Axum/Tokio/SQLx.

## ADR-002: SQLite
SQLite minimizes operational dependencies and matches the single-file deployment target. Schema and job semantics are designed specifically for SQLite.

## ADR-003: No Redis in v1
Persistent jobs are implemented with SQLite + Tokio workers. A queue abstraction can support another backend later without making it a v1 dependency.

## ADR-004: Domain model first
Canvas state is a projection of the canonical threat model to avoid coupling business semantics to a diagram library.

## ADR-005: Deterministic rules before AI
Security conclusions need repeatability, evidence and auditability. AI is deferred until the deterministic foundation is mature.

## ADR-006: Candidate before Threat
Rules generate candidates, not unreviewed formal threats, to reduce false positives and preserve human accountability.

## ADR-007: TOTP secrets are encrypted at rest, and enrolment fails closed
A TOTP shared secret must be recoverable to compute codes, so it cannot be a reference to an external secret store the way a webhook credential can. It is therefore stored as `base64(nonce || AES-256-GCM ciphertext)` under `THREAT_MODEL_ENCRYPTION_KEY`, which is read from the environment only. When the key is absent, enrolment is refused and `GET /auth/mfa` reports `available: false` — the platform will not fall back to storing a plaintext secret. Recovery codes are hashed with SHA-256, matching session-token handling, and are single-use.

## ADR-008: Filesystem is the only storage backend; StorageBackend stays a seam
Attachment bytes are written to `{THREAT_MODEL_HOME}/attachments/`. An S3-compatible backend was scoped and deliberately dropped: it would have added a network dependency to the single-binary story for the one feature that needs blob storage (file evidence, capped at 2 MiB), and the environment could not resolve the official AWS SDK. `StorageBackend` in `src/storage.rs` remains the single narrow interface (put/get) a future backend would implement, so the decision is reversible without touching callers. Backups consequently cover the database only; `attachments/` must be copied separately.

## ADR-009: OIDC is deferred until a maintained JWT library is available
OIDC was specified (per-organization providers, `user_identities` linking, PKCE, JWKS, RS256/ES256 only). It is deferred because the planned `jsonwebtoken` crate is unavailable in the build environment, and the alternative — hand-writing JWT parsing and `alg`/`exp`/`nonce`/`aud`/`iss` validation on top of `ring` — puts a classic authentication-bypass surface into a security product. Local password authentication plus TOTP remains the supported path until a maintained library can be added.
