# User Stories

## Security Engineer
- Create a project and threat model from a profile.
- Model architecture with components, flows, assets, data and boundaries.
- Run validation and deterministic threat analysis.
- Review candidates with evidence and explanations.
- Adjust risk using controlled overrides.
- Map threats to controls and verify implementations.
- Track findings and remediation, including SARIF scanner import into Findings (not Threats).
- Compare revisions and produce technical/executive reports.

## Architect/Developer
- Collaborate through comments/activity and controlled model lock. Workspace **Activity** lists model comments plus model-scoped audit events (`GET /threat-models/{id}/activity`); comments are async notes (`POST /threat-models/{id}/comments`), not real-time collaborative editing.
- Inspect why a threat was generated.
- Export/import canonical JSON/YAML (HTTP import also accepts Markdown fenced or HTML `<pre>` wrappers as a reviewable draft until commit). PDF import is deferred.

## Administrator
- Manage organizations, teams, roles, permissions, libraries, rule packs, control packs and retention policies (`/admin` Retention policy: configure days and run purge; critical audit actions/resources are never purged).

## Rule author
- Author YAML rules with the platform expression DSL.
- Run positive/negative/regression tests.
- Simulate rules without mutating the model (`POST /rules/simulate` or CLI `rule simulate`).
- Publish immutable rule-pack versions.
