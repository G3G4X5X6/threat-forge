# CLI

The CLI uses the same application services as HTTP.

| Command | Purpose |
| --- | --- |
| `server` | Run the HTTP server. `--database-url` or `DATABASE_URL` selects SQLite or PostgreSQL. |
| `migrate` | Run migrations. Same database URL flags as `server`. |
| `health` | Probe `/api/v1/health`. Used by the container health check. |
| `import` | Parse and validate a canonical JSON/YAML file, or Markdown/HTML wrapping that payload. Does not write a stored model. |
| `export` | Rewrite JSON/YAML/Markdown/HTML through the same parser as import. |
| `analyze` | Analyze a model file. |
| `validate` | Validate a model file. |
| `report` | Print Markdown from the file's security records. |
| `gate` | Answer whether a release is allowed for a canonical model file. |
| `rule test` | Run rule tests. |
| `rule simulate` | Simulate rules without mutating the model. |
| `attack extract` | Convert a STIX 2.1 file to slim Enterprise JSON. No network. |
| `plugin` | Plugin command. |
| `backup` | SQLite backup. Refused with guidance when the database is PostgreSQL. |
| `restore` | SQLite restore. Refused with guidance when the database is PostgreSQL. |

Canonical PDF export is deferred.

## CI mode

Headless commands read canonical JSON/YAML, or Markdown fenced / HTML `<pre>` wrappers, and return stable exit codes:

- `0` pass
- `1` findings
- `2` validation error
- `3` runtime error

`gate` uses the same codes as a policy check: `0` allowed, `1` blocked, `2` validation error, `3` runtime error. A pipeline can run `threat-forge gate --model model.yaml` before it builds the image.

A file carries no risk model, so file mode reads scores against the built-in DREAD ladder. `--fail-on-level` is the portable control. `--fail-on-score` is a numeric floor for callers that want one.

Coverage, Navigator, SARIF finding import and export, and report PDF rendering stay on HTTP, because the CLI has no tenant session and no stored report to render.
