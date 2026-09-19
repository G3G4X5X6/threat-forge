# Deployment

## Primary
Single binary:
```bash
./threat-modeling server
```

The binary embeds the React static build and built-in resources.

## Data directory
`THREAT_MODEL_HOME` with:
config/, data/threat-model.db, attachments/, reports/, plugins/, cache/, logs/, backups/.

## Configuration precedence
Defaults → config file → environment variables → CLI arguments.

## Environment variables
- `THREAT_MODEL_HOME` — data directory (default `./.threat-model-home`).
- `THREAT_MODEL_BIND` — listen address (default `127.0.0.1:8080`).
- `THREAT_MODEL_ENCRYPTION_KEY` — base64 of 32 random bytes. Encrypts TOTP shared secrets at rest. When unset, two-factor enrolment is refused (`GET /auth/mfa` reports `available: false`) and the rest of the product is unaffected. Generate with `openssl rand -base64 32`.

Secrets are read from the environment only and are never written to the database or a config file.

## Default storage
SQLite + local filesystem. Attachment bytes live under `{THREAT_MODEL_HOME}/attachments/` keyed `{organization_id}/{model_id}/{evidence_id}_{filename}`; the database stores only metadata (`storage_objects`, `evidence.storage_ref`). `StorageBackend` in `src/storage.rs` is the seam a second backend would implement.

## Upgrade
Binary and data are separate. Startup runs SQLx pending migrations safely.

## Backup
Provide CLI backup/restore using SQLite-safe backup and integrity/checksum verification. `threat-modeling backup` writes `{out}.sha256` (SHA-256 hex); `restore` verifies the sidecar when present and rejects mismatches. Backups cover the database only; `attachments/` must be copied separately.

## Docker
`docker compose up --build` runs the single binary as a non-root user with `THREAT_MODEL_HOME` on a named volume. External database/middleware is not required. The image embeds the React build, so no `web/dist` mount is needed.

### Verifying the image
The image is verified by running the deployed artefact, not by inspecting the Dockerfile. `scripts/verify-image.sh` builds it and then requires that it migrate, answer `GET /api/v1/health`, serve the embedded UI, and report a non-root uid; CI runs the same steps in the `image` job, so a local run and the pipeline agree on what "the image works" means. It needs Docker and network access to pull the base images.

`scripts/check_docker_context.py` covers the failure a developer without Docker cannot reproduce: `cargo build` embeds `rules/`, `templates/`, `examples/`, `data/attack/` and `web/dist` through `include_str!` and rust-embed, so a `.dockerignore` pattern that drops one of those paths breaks only the image build. The check resolves every compile-time input, accounts for the paths the Dockerfile copies in from an earlier stage, and fails listing any input an ignore pattern would exclude. It needs neither Docker nor the network, and CI runs it on every change.
