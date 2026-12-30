# Risks and controls

Threat and risk are distinct. Threat severity is separate from the risk score.

## Scoring methods

Three scoring methods can be selected:

- **DREAD** (default): five factors, each 1–10, summed. The score range is 5–50.
- **CVSS v3.1**: the eight base metrics. The stored score is the base score in tenths.
- **Likelihood × Impact**: the product of the two axes.

Each method has an organization-configurable ladder and an organization default. The band is computed on read from the final score and the active ladder. Because the methods do not share a numeric scale, gates and reports compare the band rather than a raw score across methods.

An override keeps the original calculated values. A downgrade below the calculated score is rejected without a reason. Accepting a risk needs `risk.override` and a non-blank note.

## Treatment

Treatment strategies are mitigate, accept, avoid, transfer, and reject.

Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, and `deferred`.

A mitigate risk closes once every linked control is settled: verified or not applicable. The product re-checks after a control is marked not applicable, deleted, or linked, and after a passing verification. A failed, implemented, or not-implemented control keeps the risk open. A mitigation with no control behind it is never closed automatically.

Avoid and transfer stay `treatment_planned` until a person changes the lifecycle status.

Accepting a risk can record an optional review date. An expired acceptance blocks release when the model policy says so, returns to the Findings Center Risks queue, and counts in organization work hints. The review date comes from the latest acceptance decision, so accepting the risk again without a review date clears an earlier expiry.

Closing a risk by accepting, rejecting, or marking it false positive resolves the accepted-candidate finding and its unfinished remediation. Re-opening the risk brings those twins back.

Residual risk stays a human judgement recorded on the risk. The platform reports the state of the treatment chain rather than inventing a reduction formula.

## Controls

A control records objective, description, implementation guidance, verification procedure, evidence requirements, owner, status, taxonomy, and references.

Statuses include Not Implemented, Partially Implemented, Implemented, Verified, Not Applicable, and Failed.

Verification records pass, partial, or fail. A pass is rejected when the catalog states evidence requirements and no evidence row is linked to that implementation. A control cannot be marked verified by a plain status patch; verification is the check that requires the evidence.

Threat and control are many-to-many.

## Requirements

Accepting a threat candidate writes a draft requirement beside the control implementation the rule recommends. Requirements coverage marks a requirement unsatisfied when no control is linked or none of them has passed verification.
