# Permissions and audit

## Roles

The product has fixed built-in roles plus custom roles. Administration → Access loads the permissions catalog when creating a custom role.

Permissions include `project.read`, `project.write`, `model.read`, `model.write`, `model.lock`, `model.approve`, `threat.review`, `risk.override`, `control.verify`, `requirement.verify`, `rule.publish`, `report.generate`, `analysis.run`, `audit.read`, and `admin.*`.

Approving a model requires `model.approve`, not the `model.write` permission every member holds.

## Scope

There are three permission sources:

1. The caller's organization role.
2. A project membership override.
3. A model membership override.

Teams are not an authorization scope. A team groups people for organization and reporting and grants nothing.

A model role does not open sibling models or other projects. Granting or revoking a model membership requires project admin.

Lists, dashboard counts, search, and organization inboxes follow the same scope. A caller with organization `model.read` sees every model. Otherwise the caller sees only models they can read.

## Audit

An audit event includes actor, organization, resource type and id, action, timestamp, IP, user agent, before and after values, request id, and metadata.

Workspace Audit lists events for the open model. Organization-wide audit requires `audit.read`.

## Retention

Critical security events are retained and never purged. Routine events follow organization policy. Defaults are routine audit 365 days, reports 365 days, jobs 90 days, and analysis runs 365 days.

Critical examples include permission, token, and user lifecycle, membership grants, risk overrides and acceptance, model lock and transition, control verification, authentication and two-factor events, retention changes, and import commit.
