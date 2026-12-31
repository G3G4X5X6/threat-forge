# System architecture

Threat Forge is a single Rust binary that embeds a React frontend and runs HTTP, SSE, domain engines, and persistent jobs.

<figure class="tf-figure" markdown="span">
  ![System architecture layers](../assets/diagrams/system-architecture.svg){ width="100%" style="width:100%;height:auto;" }
  <figcaption>Presentation → Axum application → domain engines → SQLite/PostgreSQL and local filesystem storage.</figcaption>
</figure>

```mermaid
flowchart TB
  UI[React / Vite / XYFlow] -->|REST + SSE| API[Rust Axum]
  API --> Auth[Auth / RBAC]
  API --> Apps[Application services]
  Apps --> Dom[Domain]
  Dom --> TE[Threat Engine]
  Dom --> RE[Rule Engine]
  Dom --> RiE[Risk Engine]
  Dom --> Val[Validation]
  Dom --> Rep[Report]
  Dom --> IE[Import / Export]
  Dom --> Plug[Plugin runtime]
  Dom --> Jobs[Job manager]
  API --> DB[(SQLite or PostgreSQL)]
  API --> FS[Local filesystem storage]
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

## Integrations seam

Jira and GitLab connectors live behind Administration → Integrations. Dry-run builds payloads without remote credentials. Live create resolves `THREAT_FORGE_SECRET_<REF>` at runtime, opens a remote issue, and stores the link as a model reference. See [Collaboration and integrations](../guides/collaboration-and-integrations.md).
