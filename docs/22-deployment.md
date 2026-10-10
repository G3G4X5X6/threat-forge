# Deployment

## Primary
Single binary:
```bash
./threat-forge server
```

The binary embeds the React static build and built-in resources.

## Data directory
`THREAT_FORGE_HOME` with:
config/, data/threat-forge.db (SQLite only), attachments/, reports/, plugins/, cache/, logs/, backups/.

When `DATABASE_URL` points at PostgreSQL, the relational store lives in Postgres; `THREAT_FORGE_HOME` still holds attachments, reports, plugins, cache, logs and backups.

## Configuration precedence
Defaults → environment variables → CLI arguments.

## Environment variables
- `THREAT_FORGE_HOME` — data directory (default `./.threat-forge-home`).
- `THREAT_FORGE_BIND` — listen address (default `127.0.0.1:8080`).
- `DATABASE_URL` — optional. `postgres://` / `postgresql://` selects PostgreSQL; `sqlite:` / omit keeps the default file under `THREAT_FORGE_HOME`. Credentials in the URL must be percent-encoded (e.g. `/` → `%2F`).
- `POSTGRES_HOST` / `POSTGRES_PORT` / `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` — alternative to `DATABASE_URL` for compose and other deployments; the app builds a correctly encoded URL. (`PGHOST` / `PGPORT` / `PGUSER` / `PGPASSWORD` / `PGDATABASE` are also accepted.)
- `THREAT_FORGE_DB_MAX_CONNECTIONS` — pool size (default `8`).
- `THREAT_FORGE_ENCRYPTION_KEY` — base64 of 32 random bytes. Encrypts TOTP shared secrets at rest. When unset, two-factor enrolment is refused (`GET /auth/mfa` reports `available: false`) and the rest of the product is unaffected. Generate with `openssl rand -base64 32`.

Secrets are read from the environment only and are never written to the database or a config file.

## Default storage
SQLite or PostgreSQL for metadata + local filesystem for attachment bytes. Attachment bytes live under `{THREAT_FORGE_HOME}/attachments/` keyed `{organization_id}/{model_id}/{evidence_id}_{filename}`; the database stores only metadata (`storage_objects`, `evidence.storage_ref`). `StorageBackend` in `src/storage.rs` is the seam a second backend would implement.

## Upgrade
Binary and data are separate. Startup runs SQLx pending migrations safely (SQLite set or Postgres set, matching `DATABASE_URL`).

## Backup
- SQLite: CLI `threat-forge backup` / `restore` with SHA-256 sidecar. Covers the database only; `attachments/` must be copied separately.
- PostgreSQL: use `pg_dump` / `pg_restore` (compose profile `backup` in `docker-compose.prod.yml`). Copy `attachments/` separately.

## Docker
### SQLite (local / minimal)
`docker compose up --build` runs the single binary as a non-root user with `THREAT_FORGE_HOME` on a named volume. External database/middleware is not required.

### PostgreSQL (one-shot production)
```bash
cp .env.example .env
# set POSTGRES_PASSWORD and THREAT_FORGE_ENCRYPTION_KEY
docker compose -f docker-compose.prod.yml up -d --build
```
Bundles `postgres:17-alpine` (healthcheck, volume, shm) and the app (`DATABASE_URL`, encryption key, healthcheck via `threat-forge health`, `cap_drop: ALL`, `no-new-privileges`). Host port defaults to `127.0.0.1:8080` (`THREAT_FORGE_PORT` overrides). Put TLS termination (Caddy, Traefik, nginx) in front of that bind.

### Verifying the image
The image is verified by running the deployed artefact, not by inspecting the Dockerfile. `scripts/verify-image.sh` builds the SQLite path and requires migrate, `GET /api/v1/health`, embedded UI, and a non-root uid. `scripts/verify-postgres.sh` exercises `docker-compose.prod.yml`. CI runs both.

`scripts/check_docker_context.py` covers the failure a developer without Docker cannot reproduce: `cargo build` embeds `rules/`, `templates/`, `examples/`, `data/attack/` and `web/dist` through `include_str!` and rust-embed, so a `.dockerignore` pattern that drops one of those paths breaks only the image build. The check resolves every compile-time input, accounts for the paths the Dockerfile copies in from an earlier stage, and fails listing any input an ignore pattern would exclude. It needs neither Docker nor the network, and CI runs it on every change.

`scripts/generate_pg_migrations.py --check` fails when `migrations/postgres` drifts from `migrations/`.
