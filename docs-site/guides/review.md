# Reviewing candidates

Rules, attack paths, and some imports produce **candidates**. A candidate becomes a formal threat only when a person accepts it.

```mermaid
flowchart TD
  Cand[Threat candidate] --> Dec{Reviewer decision}
  Dec -->|Accept| Threat[Formal threat]
  Dec -->|Reject| Rej[Rejected + reason]
  Dec -->|Suppress| Sup[Suppressed + reason]
  Sup -->|expiry passes| Cand
  Threat --> Sc[Threat scenarios]
```

## Decisions

A reviewer can accept, reject, or suppress a candidate. Suppression and rejection require a reason. Severity and assignee can be edited while the candidate is pending. Assignee is a free-text owner or team label, not a user id.

Bulk review accepts, rejects, or suppresses up to 100 ids. Every id is validated in the tenant before any decision is applied.

Accepting a candidate materializes the threat, and can record the recommended control.

| Decision | Effect |
| --- | --- |
| Accept | Creates a formal threat from the candidate. |
| Reject | Records rejection with a required reason. |
| Suppress | Hides the candidate until an optional expiry; then it returns to pending review. |

## Suppression expiry

A suppression can carry an expiry set on the Review tab. Once it passes, the candidate is pending review again in the Review tab, the Candidates queue, and reports. The stored reason and expiry remain as the record of the earlier decision.

A suppression with no expiry, or one whose expiry is still ahead, stays suppressed.

When a candidate whose suppression has expired is accepted or rejected, singly or in bulk, the earlier suppression expiry is cleared. Suppressing a reopened candidate again records the new suppression's own expiry.

## Library threats

Threat libraries exist at global, organization, and project levels. Instantiating a library threat creates a formal threat plus a scenario, risk, finding, and remediation. A project-scoped library item is resolved only for that model's project.

## Manual threats

A threat can be recorded by hand when the analyst identified it rather than a rule or the library. Manual threats still participate in scenarios, risks, and controls.

## Imported Threat Dragon threats

OWASP Threat Dragon JSON threats enter as reviewable candidates (`generated_by=threat_dragon_import`). They follow the same accept / reject / suppress path and are never auto-accepted. See [Import and export](import-export.md).

## After acceptance

Accepted threats can gain scenarios. Scenarios can gain risks. Risks drive treatment and controls. See [Risks and controls](risks-and-controls.md) and [Findings and release gate](findings-and-release-gate.md).

For every candidate, review can show the rule, scope, evaluated conditions, actual values, traversal, evidence, and recommendation. Blank recommendation entries are omitted. The product does not invent missing advice.
