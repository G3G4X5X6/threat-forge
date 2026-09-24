# Permission and Audit

## RBAC
Fixed built-in roles plus custom roles. Fine-grained permissions such as:
project.read, project.write, model.read, model.write, model.lock, model.approve, threat.review, risk.override, control.verify, requirement.verify, rule.publish, report.generate, analysis.run, audit.read, admin.*

`rule.publish` gates `POST /rule-versions/{id}/publish` (draft → published). Draft rule versions are created with `POST /rule-versions` (admin). Published versions are treated as immutable.

## Scope
Organization roles can be overridden at Project membership level, and again on a single threat model. These three sources are the whole authorization model: **teams are not one of them**. A team (`docs/04`) groups people for organization and reporting and grants nothing, so a team member's permissions are exactly their organization role plus any project or model override.

`GET/POST /projects/{id}/members` lists and grants enriched memberships (`email`, `display_name`, `role_name`).
`DELETE /projects/{id}/members/{user_id}` revokes a project override.
`GET/POST /threat-models/{id}/members` and `DELETE /threat-models/{id}/members/{user_id}` grant a role that applies only to that model. Grant and revoke require project admin, not the model role itself, so a model member cannot widen access.
Authorization checks (`on_project`, then `on_model`) accept the caller’s organization permissions, a matching project-membership permission, or a matching model-membership permission. A model role does not open sibling models or other projects. The same role's permissions apply to that model's writes: architecture, threats, risks, controls, evidence, comments, analysis, and reports. Shared catalogs (libraries, taxonomy, control catalog, templates) are readable when any membership grants `model.read`. Analysis jobs and runs are readable only when the caller can read the model named in the job payload or run. Projects and model lists for a caller without organization `project.read` include only the projects and models that membership actually opens. Dashboard counts, search, and the organization candidate, control, finding, and remediation inboxes use the same scope: organization `model.read` sees every model; otherwise only models the caller can read. Workspace Audit lists events for the open model (`GET /threat-models/{id}/audit`) for anyone who can read that model, and the tab filters by exact action and resource type. Optional exact `action` and `resource_type` query parameters filter that list and `GET /audit-events`. Administration lists the organization-wide events when the caller holds `audit.read`, with the same filters. `GET /audit-events` remains organization-wide and requires `audit.read`.

## Audit
Immutable AuditEvent includes actor, organization, resource type/id, action, timestamp, IP, user agent, before/after, request ID and metadata.

## Retention
Critical security events retained long-term; routine events follow organization policy configured at `GET/PUT /api/v1/retention-policy` (admin). `POST /api/v1/retention-policy/purge` deletes aged routine audit events, reports, jobs, and analysis runs for the organization.

Critical examples: permission/token/user lifecycle, project and model membership grants (`project_member`, `threat_model_member`), team roster changes (`team_member`, which grant nothing but are still administrative acts), risk overrides/acceptance, risk status changes (`status`), model lock/transition, control verification (`verify`), password/email auth events, two-factor events (`mfa_challenge`, `mfa_failed` on resource `user`; `mfa_login` on resource `session`; `mfa_enroll_started`, `mfa_enabled`, `mfa_disabled` on resource `user`), retention changes, import commit (`import_commit`), ATT&CK catalog import (`attack_catalog_import`), SARIF finding import (`import`). These actions are never purged. Recording a manual risk uses action `create` on resource `risk` and is routine.
Routine examples: comment create/delete, generic model writes, analysis churn that is not security-critical, import draft create/discard, rule exception create/delete (`rule_exception`), external reference create/delete (`reference`), and core record removal, which audits `delete` on `threat`, `threat_scenario`, `risk`, `control`, `finding`, `remediation`, or `evidence` with the owning model in the metadata.

Defaults: routine audit 365d, reports 365d, jobs 90d, analysis runs 365d (1–3650 allowed).
