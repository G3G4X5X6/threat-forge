# User Stories

## Security Engineer
- Create a project and threat model from a profile.
- Model architecture with components, flows, assets, data and boundaries.
- Run validation and deterministic threat analysis.
- Review candidates with evidence and explanations, and record a model rule exception so a later Analyze skips that rule.
- Add further scenarios to a formal threat.
- Adjust risk using controlled overrides, and record a manual scored risk optionally attached to a scenario. Risks that are not yet closed (`open`, `in_review`, `treatment_planned`, `deferred`), and accepted risks whose review date has passed, appear in the Findings Center queue (`/findings/risks`) and in the Projects work hint, each row deep-linking to the model's Risks tab. Choosing **mitigate**, implementing the linked control, attaching evidence, and recording a **pass** verification advances the risk to `mitigated` and resolves the twin finding/remediation created on accept, so the release gate is not left stranded on `treatment_planned`. Accepting, rejecting, or marking the risk false positive likewise resolves that twin tracking row.
- Map threats to controls and verify implementations.
- Track findings and remediation, including SARIF scanner import into Findings (not Threats).
- Compare revisions and produce technical/executive reports.

## Architect/Developer
- Collaborate through comments/activity and controlled model lock. Workspace **Activity** lists model comments plus model-scoped audit events (`GET /threat-models/{id}/activity`); comments are async notes (`POST /threat-models/{id}/comments`), not real-time collaborative editing.
- Inspect why a threat was generated. The Threats inspector reuses the originating candidate's recorded explanation when `candidate_id` still resolves; it does not invent one.
- Export/import canonical JSON/YAML (HTTP import also accepts Markdown fenced or HTML `<pre>` wrappers as a reviewable draft until commit). PDF import is deferred.

## Administrator
- Manage organizations, teams, roles, permissions, libraries, rule packs, control packs and retention policies (`/admin/retention`: configure days and run purge; critical audit actions/resources are never purged). Project and model membership grants are retained.

## Rule author
- Author YAML rules with the platform expression DSL.
- Run positive/negative/regression tests.
- Simulate rules without mutating the model (`POST /rules/simulate` or CLI `rule simulate`).
- Publish immutable rule-pack versions.
