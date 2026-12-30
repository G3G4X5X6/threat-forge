# Deployment

## Single binary

```bash
./threat-forge server
```

The binary embeds the React static build and built-in resources.

## Data directory

`THREAT_FORGE_HOME` holds `config/`, the SQLite database when SQLite is used, `attachments/`, `reports/`, `plugins/`, `cache/`, `logs/`, and `backups/`.

When the database is PostgreSQL, the relational store lives in Postgres. `THREAT_FORGE_HOME` still holds attachments, reports, plugins, cache, logs, and backups.

## Configuration

Precedence is defaults, then environment variables, then CLI arguments.

- `THREAT_FORGE_HOME` — data directory (default `./.threat-forge-home`).
- `THREAT_FORGE_BIND` — listen address (default `127.0.0.1:8080`).
- `DATABASE_URL` — optional. A `postgres://` or `postgresql://` URL selects PostgreSQL. SQLite is the default.
- `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` — alternative to `DATABASE_URL`. The production compose file uses these discrete variables.
- `THREAT_FORGE_DB_MAX_CONNECTIONS` — pool size (default `8`).
- `THREAT_FORGE_ENCRYPTION_KEY` — base64 of 32 random bytes. Encrypts TOTP shared secrets at rest. When unset, two-factor enrolment is refused and the rest of the product is unaffected.

Secrets are read from the environment only and are never written to the database or a config file.

## Storage

Metadata is in SQLite or PostgreSQL. Attachment bytes live on the local filesystem under `{THREAT_FORGE_HOME}/attachments/`. The database stores metadata and a storage reference.

## Docker

SQLite:

```bash
docker compose up --build
```

This runs the single binary as a non-root user with `THREAT_FORGE_HOME` on a named volume. No external database is required.

PostgreSQL:

```bash
cp .env.example .env
# set POSTGRES_PASSWORD and THREAT_FORGE_ENCRYPTION_KEY
docker compose -f docker-compose.prod.yml up -d --build
```

The host port defaults to `127.0.0.1:8080`. Put TLS termination in front of that bind.

## Verify the image

`scripts/verify-image.sh` builds the SQLite path and requires migrate, `GET /api/v1/health`, the embedded UI, and a non-root user. `scripts/verify-postgres.sh` exercises the production compose file.

## Backup

- SQLite: `threat-forge backup` / `restore`, with a SHA-256 sidecar. This covers the database only. Copy `attachments/` separately.
- PostgreSQL: use `pg_dump` / `pg_restore`. Copy `attachments/` separately.

## Upgrade

Binary and data are separate. Startup runs pending SQLx migrations for the selected database.
