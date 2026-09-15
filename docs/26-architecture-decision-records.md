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
