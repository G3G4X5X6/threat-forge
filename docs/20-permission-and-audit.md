# Permission and Audit

## RBAC
Fixed built-in roles plus custom roles. Fine-grained permissions such as:
project.read, project.write, model.read, model.write, model.lock, threat.review, risk.override, control.verify, rule.publish, report.generate, admin.*

## Scope
Organization roles can be overridden at Project membership level.
`GET/POST /projects/{id}/members` lists and grants enriched memberships (`email`, `display_name`, `role_name`).
`DELETE /projects/{id}/members/{user_id}` revokes a project override.
Authorization checks (`on_project`) accept either the caller’s organization permissions or a matching permission from the project membership role.

## Audit
Immutable AuditEvent includes actor, organization, resource type/id, action, timestamp, IP, user agent, before/after, request ID and metadata.

## Retention
Critical security events retained long-term; routine events follow organization policy.

Critical examples: permission changes, risk overrides/acceptance, model publish/lock, rule publish, control verification, token lifecycle.
