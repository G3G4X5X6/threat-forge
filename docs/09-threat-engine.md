# Threat Engine

## Pipeline
Model Revision → Validation → Analysis Run → Rule Context → Rule Evaluation → Candidate Fingerprint → Candidate Store → Human Review → Threat.

Analysis Run `trigger` is `api` for manual/API/CLI Analyze, or `save` / `publish` / `scheduled` when Analysis Policy enqueues the same job.

## Candidate metadata
rule_id, rule_version, rule_pack_version, source, generated_by, confidence, severity, affected_element_ids, evidence, recommendations, fingerprint.

## Deduplication
Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while all rule sources/evidence remain traceable.

## Explainability
For every candidate expose rule, scope, evaluated conditions, actual values, traversal, evidence and recommendation.

## Review
Accept, reject, suppress, **severity and assignee edits** (`PATCH /candidates/{id}`), and **bulk review** (`POST /candidates/bulk`, max 100 ids). Suppression and rejection still require a reason. Bulk validates every id in the tenant first, then applies. Severity is `info|low|medium|high|critical`; accept materializes the patched severity onto the Threat. Assignee is a free-text owner/team label, not a user-id foreign key.

## Threat library
Global System Library + Organization Library + Project Custom Library.
`GET /libraries?project_id=` filters to global + org + that project. Instantiating a library threat (`POST /threat-models/{id}/threats` with `library_id`) resolves project-scoped items for the model's project only (not other projects). Optional `affected_element_ids` attach the threat to canvas elements.
Library items produce a formal Threat (`generated_by=library`) plus Scenario / Risk / Finding / Remediation.

SARIF import (`POST /threat-models/{id}/findings/import`) is not analysis. It stores scanner results as Finding + Evidence (`source=sarif`), never as Threat or Threat Candidate. Re-import skips matching fingerprints. Unique architecture name/id matches are recorded on evidence, not invented as component links when ambiguous.
