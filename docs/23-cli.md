# CLI

Commands:
- `server`
- `migrate`
- `import` (parse/validate a canonical JSON/YAML file, or Markdown/HTML wrapping that payload; does not write a stored model)
- `export`
- `analyze`
- `validate`
- `report`
- `rule test`
- `rule simulate`
- `attack extract` (STIX 2.1 file → slim Enterprise JSON; no network)
- `plugin`
- `backup`
- `restore`

## CI mode
Headless commands read canonical JSON/YAML (or Markdown fenced / HTML `<pre>` wrappers) and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

CLI uses the same application services as HTTP. Coverage, Navigator, and SARIF finding import stay on HTTP because the CLI has no tenant session.
