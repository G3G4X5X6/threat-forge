# Threat Engine

## Pipeline
Model Revision → Validation → Analysis Run → Rule Context → Rule Evaluation → Candidate Fingerprint → Candidate Store → Human Review → Threat.

## Candidate metadata
rule_id, rule_version, rule_pack_version, source, generated_by, confidence, severity, affected_element_ids, evidence, recommendations, fingerprint.

## Deduplication
Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while all rule sources/evidence remain traceable.

## Explainability
For every candidate expose rule, scope, evaluated conditions, actual values, traversal, evidence and recommendation.

## Review
Accept, reject, suppress, edit, assign, severity/status change and bulk operations. Suppression requires reason and optional expiry.

## Threat library
Global System Library + Organization Library + Project Custom Library.
`GET /libraries?project_id=` filters to global + org + that project. Instantiating a library threat (`POST /threat-models/{id}/threats` with `library_id`) resolves project-scoped items for the model's project only (not other projects). Optional `affected_element_ids` attach the threat to canvas elements.
Library items produce a formal Threat (`generated_by=library`) plus Scenario / Risk / Finding / Remediation.
