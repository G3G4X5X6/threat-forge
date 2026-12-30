# Quick start

Threat Forge runs as a single Rust binary with the React frontend embedded. The default store is SQLite. PostgreSQL is optional.

## SQLite, one container

```bash
openssl rand -base64 32   # put this in THREAT_FORGE_ENCRYPTION_KEY
docker compose up --build # http://127.0.0.1:8080
```

`THREAT_FORGE_ENCRYPTION_KEY` is optional for running the product. Without it, two-factor enrolment is refused rather than storing a plaintext secret.

## PostgreSQL production stack

```bash
cp .env.example .env
# set POSTGRES_PASSWORD and THREAT_FORGE_ENCRYPTION_KEY in .env
docker compose -f docker-compose.prod.yml up -d --build   # http://127.0.0.1:8080
```

The production compose file selects Postgres through discrete `POSTGRES_*` variables, not through `DATABASE_URL`. The image embeds the frontend bundle and runs as a non-root user.

## Run from source

```bash
# backend
cargo run -- server --dev --bind 127.0.0.1:8080

# frontend (dev)
cd web && npm install && npm run dev
```

For a production image of the UI in one binary:

```bash
cd web && npm install && npm run build
cargo run --release -- server
```

The data directory defaults to `./.threat-forge-home` or `$THREAT_FORGE_HOME`.

## First use

The MVP binary covers the closed loop:

1. First-run setup (organization + owner, Argon2id)
2. Projects and threat models
3. Architecture canvas (canonical model is the source of truth)
4. Validation engine and YAML rule analysis via SQLite jobs
5. Candidate review → Threat / Scenario / Risk / Control / Finding / Evidence
6. Technical and executive Markdown reports
7. CLI `server`, `migrate`, `validate`, `analyze`, `rule test|simulate`, `backup`/`restore`
8. REST `/api/v1`, OpenAPI at `/api/v1/openapi.json`, job SSE
9. Optional TOTP second factor with single-use recovery codes

## Two-factor authentication

Set `THREAT_FORGE_ENCRYPTION_KEY` to base64-encoded 32 random bytes to enable TOTP enrolment:

```bash
export THREAT_FORGE_ENCRYPTION_KEY="$(openssl rand -base64 32)"
```

Without it the product runs normally, but enrolment is refused rather than storing a plaintext secret. The account menu has a Two-factor authentication panel. Sign-in asks for a code or a recovery code once a factor is confirmed.

## Headless check

```bash
cargo run -- validate --model examples/example-threat-model.yaml
cargo run -- analyze --model examples/example-threat-model.yaml
# exit 0 pass, 1 findings, 2 validation error, 3 runtime error
```

See [Deployment](../reference/deployment.md) for data directories, backups, and image verification.
