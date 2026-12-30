# System architecture

```text
React/Vite + XYFlow
        │ REST + SSE
        ▼
Rust Axum
 ├─ Auth / RBAC
 ├─ Application Services
 ├─ Domain
 ├─ Threat Engine
 ├─ Rule Engine
 ├─ Risk Engine
 ├─ Validation
 ├─ Report
 ├─ Import/Export
 ├─ Plugin Runtime
 └─ Job Manager
        │
        ├─ SQLite (WAL/FTS5/JSON) or PostgreSQL
        └─ Local filesystem storage
```

## Single binary

Frontend static assets are embedded into the Rust executable. Built-in rules, templates, and libraries can also be embedded. External plugins and data are optional.

## Runtime

Tokio runs HTTP and worker pools. Jobs are persisted in the database and use transactional claiming and leases. No Redis or other middleware is required.

## Layers

Presentation → Application → Domain → Infrastructure. Domain code must not depend on Axum or the UI.

## Stack

Rust + Axum + Tokio + SQLx + SQLite (default) / PostgreSQL (optional) + React/TypeScript/Vite + XYFlow + utoipa + SSE.

## Concurrency

SQLite WAL, short transactions, bounded worker concurrency, and job leases. Long write transactions are avoided.

## Storage

Attachment bytes use the local filesystem. The storage interface is the seam a second backend would implement. The filesystem is the storage backend in use.
