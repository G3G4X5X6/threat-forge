# System Architecture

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
        ├─ SQLite (WAL/FTS5/JSON)
        └─ Storage Backend (Local default / S3 compatible)
```

## Single binary
Frontend static assets are embedded into the Rust executable. Built-in rules, templates and libraries can also be embedded. External plugins/data are optional.

## Runtime
Tokio runs HTTP and worker pools. SQLite-backed jobs use transactional claiming/leases. No Redis or other middleware is required.

## Layers
Presentation → Application → Domain → Infrastructure. Domain code must not depend on Axum or UI.

## Concurrency
SQLite WAL, short transactions, bounded worker concurrency and job leases. Avoid long write transactions.
