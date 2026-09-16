# Backend Design

## Rust crates/modules
Suggested workspace:
- `app`
- `api`
- `auth`
- `domain`
- `application`
- `infrastructure`
- `db`
- `threat-engine`
- `rule-engine`
- `risk-engine`
- `validation-engine`
- `report-engine`
- `import-export`
- `job-system`
- `plugin-runtime`
- `cli`

Keep domain entities and application services framework-independent.

## Axum
REST resources under `/api/v1`. SSE endpoints for jobs/analysis/report progress.

## Error contract
```json
{"error":{"code":"THREAT_MODEL_LOCKED","message":"Threat model architecture is locked","details":{},"request_id":"..."}}
```

## API contract
utoipa generates OpenAPI from Rust definitions. The frontend hand-maintains a TypeScript client against that OpenAPI contract; automated OpenAPI→TS generation is planned but not the only allowed v1 path.
