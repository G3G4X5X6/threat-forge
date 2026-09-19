# CLI

Commands:
- `server`
- `migrate`
- `import` (parse/validate a canonical JSON/YAML file, or Markdown/HTML wrapping that payload; does not write a stored model)
- `export` (rewrite JSON/YAML/Markdown/HTML through the same parser as import; `--format` or the output extension selects json, yaml, markdown, or html; canonical PDF is deferred)
- `analyze`
- `validate`
- `report` (reads the same wrappers as import; prints Markdown from the file's security records, including findings and risks. Catalog evidence requirements are omitted because the CLI has no control catalog. File attachment bytes are not in the file.)
- `rule test`
- `rule simulate`
- `attack extract` (STIX 2.1 file → slim Enterprise JSON; no network)
- `plugin`
- `backup`
- `restore`

## CI mode
Headless commands read canonical JSON/YAML (or Markdown fenced / HTML `<pre>` wrappers) and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

CLI uses the same application services as HTTP. Coverage, Navigator, SARIF finding import and export, and report PDF rendering stay on HTTP because the CLI has no tenant session and no stored report to render.
