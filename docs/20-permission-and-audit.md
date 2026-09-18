# Permission and Audit

## RBAC
Fixed built-in roles plus custom roles. Fine-grained permissions such as:
project.read, project.write, model.read, model.write, model.lock, threat.review, risk.override, control.verify, rule.publish, report.generate, analysis.run, audit.read, admin.*

`rule.publish` gates `POST /rule-versions/{id}/publish` (draft → published). Draft rule versions are created with `POST /rule-versions` (admin). Published versions are treated as immutable.

## Scope
Organization roles can be overridden at Project membership level.
`GET/POST /projects/{id}/members` lists and grants enriched memberships (`email`, `display_name`, `role_name`).
`DELETE /projects/{id}/members/{user_id}` revokes a project override.
Authorization checks (`on_project`) accept either the caller’s organization permissions or a matching permission from the project membership role.

## Audit
Immutable AuditEvent includes actor, organization, resource type/id, action, timestamp, IP, user agent, before/after, request ID and metadata.

## Retention
Critical security events retained long-term; routine events follow organization policy configured at `GET/PUT /api/v1/retention-policy` (admin). `POST /api/v1/retention-policy/purge` deletes aged routine audit events, reports, jobs, and analysis runs for the organization.

Critical examples: permission/token/user lifecycle, risk overrides/acceptance, risk status changes (`risk` / `status`), model lock/transition, control verification, password/email auth events, retention changes, import commit, ATT&CK catalog import (`attack_catalog_import`), SARIF finding import (`finding` / `import`).
Routine examples: comment create/delete, generic model writes, analysis churn that is not security-critical, import draft create/discard.

Defaults: routine audit 365d, reports 365d, jobs 90d, analysis runs 365d (1–3650 allowed).
