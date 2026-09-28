# Release Gate

## Why
The platform already judged whether a model was in a releasable state, but only as report prose: the executive report counted open high risks and open high findings inline and rendered a sentence. Nothing could act on that judgement, no endpoint answered "may this release ship?", and a second caller would have had to re-implement the same threshold. `src/engines/gate.rs` owns the judgement now, so the report, the publish transition and the CLI cannot disagree.

## Policy
`GatePolicy` carries:

- `fail_on_level` (default `high`): the lowest risk band that blocks. This is the **primary** control and the method-independent one: the band travels on each risk row from the active model's ladder, so a DREAD total (5–50), a CVSS base score (0.0–10.0), and a matrix product (1–25) are each judged by their own scale.
- `fail_on_risk_score` (no default): an optional numeric floor for callers that want one. The three scoring methods do not share a numeric scale, so a fixed number cannot be the platform default without passing weak risks on one method or blocking strong ones on another; the band is what the default decision uses.
- `fail_on_finding_severity` (default `high`): the lowest finding severity that blocks.
- `require_controls_verified` (default off): every control implementation must be `verified` or `not_applicable`.
- `fail_on_expired_acceptance` (default on): an `accepted` risk whose `accept_expires_at` has passed is open work again.

A policy naming a severity the platform does not have is rejected rather than silently passing everything. Bands are `info`, `low`, `medium`, `high`, `critical`.

## Decision
`evaluate(policy, risks, findings, controls, today)` is pure: the caller supplies the records and the date, so the engine has no database. It returns `GateDecision { allowed, posture, open_high_risks, open_high_findings, policy, blockers }`. Every blocker is reported, not just the first, and each carries a stable `code` plus the offending record id so an interface can offer to open it:

- `open_high_risk` — the risk is not one of `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, and its band reaches the threshold (or, when a caller set `fail_on_risk_score`, its score does).
- `open_high_finding` — the finding is `open`/`in_progress` at or above the severity threshold.
- `unverified_control` — only when `require_controls_verified` is set.
- `expired_acceptance` — the risk is `accepted` and its review date is before today.

`posture` is the same sentence the executive report printed, and `open_high_risks`/`open_high_findings` are the counts behind it, so a report renders the gate's answer instead of re-counting.

## Surfaces
- `GET /threat-models/{id}/release-gate` (`model.read`) answers with the decision. Optional query parameters override the policy fields (`fail_on_level`, `fail_on_risk_score`, `fail_on_finding_severity`, `require_controls_verified`, `fail_on_expired_acceptance`).
- `POST /threat-models/{id}/transition` to `published` runs referential validation first, then the gate with the default policy, and refuses the transition with every blocker named. Referential integrity alone was never a release judgement: a model with an open critical risk used to publish cleanly.
- `threat-forge gate --model <file>` answers for a canonical model file, with `--fail-on-level`, `--fail-on-score`, `--fail-on-severity`, `--require-controls-verified` and `--json`, and exits `1` when blocked (the existing CI convention: `0` pass, `1` blocked, `2` validation error, `3` runtime error). A file carries no risk model, so file mode reads scores against the built-in DREAD ladder.
- The executive report renders the decision the caller passes in; without one it evaluates the default policy over the rows at hand.
- Workspace shows a `release blocker` chip when the gate refuses, and each blocker in it opens the record it names: `subject_id` is the offending risk, finding, or control implementation's id, so the chip is a to-do list rather than prose to search for. A blocker code this build does not recognise is still shown, without a link.

## Testing
`src/engines/gate.rs` unit-tests each blocker, the settled-status exceptions, a band whose ladder marks a score `critical`, the configurable thresholds, expiry (including `fail_on_expired_acceptance: false` and a stray date on an open risk), and the policy validator. `tests/v1.rs` covers the endpoint on a clean and a blocked model, a policy query parameter, the rejected unknown severity, and the publish transition refusing a model with an accepted candidate's risk.
