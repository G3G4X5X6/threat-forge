# Threat Engine

## Pipeline
Model Revision → Validation → Analysis Run → Rule Context → Rule Evaluation → Candidate Fingerprint → Candidate Store → Human Review → Threat.

Analysis Run `trigger` is `api` for manual/API/CLI Analyze, or `save` / `publish` / `scheduled` when Analysis Policy enqueues the same job.

## Candidate metadata
rule_id, rule_version, rule_pack_version, source, generated_by, confidence, severity, affected_element_ids, evidence, recommendations, fingerprint.

## Deduplication
Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while all rule sources/evidence remain traceable.

## Explainability
For every candidate expose rule, scope, evaluated conditions, actual values, traversal, evidence and recommendation. Review and technical reports show the stored recommendation strings; they omit blank or non-string entries and do not invent missing advice.

## Review
Accept, reject, suppress, **severity and assignee edits** (`PATCH /candidates/{id}`), and **bulk review** (`POST /candidates/bulk`, max 100 ids). Suppression and rejection still require a reason. Bulk validates every id in the tenant first, then applies. Severity is `info|low|medium|high|critical`; accept materializes the patched severity onto the Threat. Assignee is a free-text owner/team label, not a user-id foreign key. `GET /candidates` returns that label (null when unset) with each pending row. `assignee` is an optional exact-match query; a blank value lists the whole pending queue. A model rule exception skips new candidates for one rule on later Analyze runs; it does not review rows already stored. Each succeeded run also writes `analysis_results`: one payload per engine hit, marked `recorded` or `skipped_exception`. `GET /analysis-runs/{id}/results` returns those rows to callers who can read the model.

## Threat library
Global System Library + Organization Library + Project Custom Library.
`GET /libraries?project_id=` filters to global + org + that project. Instantiating a library threat (`POST /threat-models/{id}/threats` with `library_id`) resolves project-scoped items for the model's project only (not other projects). Optional `affected_element_ids` attach the threat to canvas elements.
Library items produce a formal Threat (`generated_by=library`) plus Scenario / Risk / Finding / Remediation.

## Manual authoring
`POST /threat-models/{id}/threats` without a `library_id` records a threat the analyst identified rather than one a rule or the library produced. `title` is then required; `description`, `severity` (`low|medium|high|critical`, default `medium`), `stride`, `confidence` (0–1) and `taxonomy` are optional, and `affected_element_ids` must already exist on that model. The threat is stored with `generated_by=manual`, no `candidate_id` and no `library_id`, and **only the threat is created** — no scenario, risk, finding, remediation, or evidence is fabricated, because inventing a treatment nobody decided on would contradict the platform's evidence rule. The analyst adds scenarios and risks as the analysis develops, or accepts a candidate instead. The Threats inspector states that the threat was recorded by hand and that no rule explanation exists, and report lines end with `recorded manually`.

SARIF import (`POST /threat-models/{id}/findings/import`) is not analysis. It stores scanner results as Finding + Evidence (`source=sarif`), never as Threat or Threat Candidate. Re-import skips matching fingerprints. Unique architecture name/id matches are recorded on evidence, not invented as component links when ambiguous.
