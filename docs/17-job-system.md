# Job System

## Why
Analysis, import/export and report generation must not block HTTP requests.

## Queue
SQLite persistent jobs + Tokio workers.

## States
Pending → Queued → Running → Succeeded/Failed/Canceled; Canceling and Retry are supported.

## Job record
id, organization_id, type, status, priority, payload_json, progress, worker_id, attempts, max_attempts, available_at, lease_until, timestamps, error.

## Claim
Use short transactional claim/lease semantics (`BEGIN IMMEDIATE` where appropriate). Workers heartbeat long jobs.

## Concurrency
Global bounded worker pool + per-job-type concurrency + organization quota.

## Progress
Persist coarse progress and stream events through SSE; polling remains fallback.

Workspace Analyze uses `POST /threat-models/{id}/analyze?wait=false`, then listens on `/analysis-runs/{id}/events` (with `GET /jobs/{id}` polling if SSE is missed). Both the job and the analysis run are readable only by callers who can read the model in the payload. The API still defaults to `wait=true` for CLI/tests and callers that need a synchronous response. Analysis Policy can enqueue the same analysis job on architecture save, model publish, or a delayed `schedule_hours` tick (`trigger` = `save` / `publish` / `scheduled`).

## Job types
Analysis, Import, Export, Report, Validation, Rule Test, Plugin Execution.
