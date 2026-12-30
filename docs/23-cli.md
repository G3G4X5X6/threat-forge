# CLI

Commands:
- `server` (`--database-url` / `DATABASE_URL` selects SQLite or PostgreSQL)
- `migrate` (same database URL flags as `server`)
- `health` (probe `/api/v1/health`; used by container HEALTHCHECK)
- `import` (parse/validate a canonical JSON/YAML file, or Markdown/HTML wrapping that payload; does not write a stored model)
- `export` (rewrite JSON/YAML/Markdown/HTML through the same parser as import; `--format` or the output extension selects json, yaml, markdown, or html; canonical PDF is deferred)
- `analyze` (prints the rule hits of a canonical model file and exits 1 when there are any; a hit whose rule has an active rule exception in the file is skipped, the same as a stored Analyze run, and an expired exception no longer skips its rule; hits come from the rule packs of the modeling kit the file carries, the same packs a stored Analyze run selects, and a file without a kit runs the full builtin pack)
- `validate`
- `report` (reads the same wrappers as import; prints Markdown from the file's security records, including findings and risks. Catalog evidence requirements are omitted because the CLI has no control catalog. File attachment bytes are not in the file. The technical report shows the latest verification recorded for each control, the same one the stored technical report shows.)
- `gate` (answers whether a release is allowed for a canonical model file: the same default policy the report prints and the publish transition enforces. `--fail-on-level`, `--fail-on-score`, `--fail-on-severity`, `--require-controls-verified` and `--json` adjust or format the answer. A flag that is not passed leaves that field of the file's policy alone, and `--require-controls-verified=false` lifts a requirement the file's policy sets; every blocker is printed with its code and record id. An exported file carries the organization's active risk model, so scores are read against the same score ladder as the stored model's gate (a file without it is read against the built-in DREAD ladder), and `--fail-on-level` is the portable control — `--fail-on-score` is a numeric floor for callers that want one)
- `rule test`
- `rule simulate`
- `attack extract` (STIX 2.1 file → slim Enterprise JSON; no network)
- `plugin`
- `backup` (SQLite only; refuse with guidance when `DATABASE_URL` is Postgres)
- `restore` (SQLite only; refuse with guidance when `DATABASE_URL` is Postgres)

## CI mode
Headless commands read canonical JSON/YAML (or Markdown fenced / HTML `<pre>` wrappers) and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

`gate` uses the same codes as a policy check: `0` allowed, `1` blocked, `2` validation error, `3` runtime error. So a pipeline can gate a release with `threat-forge gate --model model.yaml` before it builds the image.

CLI uses the same application services as HTTP. Coverage, Navigator, SARIF finding import and export, and report PDF rendering stay on HTTP because the CLI has no tenant session and no stored report to render.
