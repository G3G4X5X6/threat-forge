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

## Default storage
SQLite + local filesystem.

## Optional storage
S3-compatible backend through StorageBackend abstraction.

## Upgrade
Binary and data are separate. Startup runs SQLx pending migrations safely.

## Backup
Provide CLI backup/restore using SQLite-safe backup and integrity/checksum verification. `threat-modeling backup` writes `{out}.sha256` (SHA-256 hex); `restore` verifies the sidecar when present and rejects mismatches.

## Docker
A minimal single-container image can run the same binary. External database/middleware is not required.
