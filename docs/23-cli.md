# CLI

Commands:
- `server`
- `migrate`
- `import`
- `export`
- `analyze`
- `validate`
- `report`
- `rule test`
- `rule simulate`
- `plugin`
- `backup`
- `restore`

## CI mode
Headless commands read canonical JSON/YAML and return stable exit codes:
0 pass, 1 findings, 2 validation error, 3 runtime error.

CLI uses the same application services as HTTP.
