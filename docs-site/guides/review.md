# Reviewing candidates

Rules produce candidates. A person reviews them before they become threats.

## Decisions

A reviewer can accept, reject, or suppress a candidate. Suppression and rejection require a reason. Severity and assignee can be edited while the candidate is pending. Assignee is a free-text owner or team label, not a user id.

Bulk review accepts, rejects, or suppresses up to 100 ids. Every id is validated in the tenant before any decision is applied.

Accepting a candidate materializes the threat, and can record the recommended control.

## Suppression expiry

A suppression can carry an expiry set on the Review tab. Once it passes, the candidate is pending review again in the Review tab, the Candidates queue, and reports. The stored reason and expiry remain as the record of the earlier decision.

A suppression with no expiry, or one whose expiry is still ahead, stays suppressed.

When a candidate whose suppression has expired is accepted or rejected, singly or in bulk, the earlier suppression expiry is cleared. Suppressing a reopened candidate again records the new suppression's own expiry.

## Library threats

Threat libraries exist at global, organization, and project levels. Instantiating a library threat creates a formal threat plus a scenario, risk, finding, and remediation. A project-scoped library item is resolved only for that model's project.

## Manual threats

A threat can be recorded by hand when the analyst identified it rather than a rule or the library. The title is required. Only the threat is created. No scenario, risk, finding, remediation, or evidence is fabricated. The analyst adds scenarios and risks as the analysis develops, or accepts a candidate instead.

## SARIF findings

SARIF import stores scanner results as findings and evidence. It is not analysis, and it does not create a threat or a threat candidate. Re-import skips matching fingerprints.
