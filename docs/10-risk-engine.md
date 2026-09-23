# Risk Engine

## Default
5×5 Likelihood × Impact (global seeded model `Default 5x5@1.0.0`).

## Bands
A model carries its own **score ladder**: ascending `bands` of `{max, level}` where every score up to and including `max` reads as `level`. A definition without bands falls back to the 5×5 ladder (`1-5 low`, `6-11 medium`, `12-19 high`, `20+ critical`), so an older stored definition keeps working. `POST /risk-models` fills bands scaled to the definition's own axes when the caller does not supply them: the top of the matrix is always `critical`. Without that, a 3×3 matrix caps at 9 and could never read high or critical against the fixed 5×5 cutoffs.

The band is **computed on read**, never stored: risk payloads carry `level` derived from `final_score` against the active model, so re-pointing an organization at another risk model re-labels every existing risk. A risk model whose bands are unusable (blank level, no rows) falls back to the default ladder; stored bands are sorted, de-duplicated, and their last entry is treated as open-ended so a score above every cutoff still has a level.

## Extensibility
Multiple risk models are supported. Organizations can store additional matrices and set one as the **organization default**. When present, the org default overrides the global default for:

- Threat candidate / library accept scoring (`from_severity_with`)
- Risk override scoring (`score_with`)
- Analysis run `risk_model_version` label (`Name@version`)
- Every risk's `level`

Admin: create models (optionally as default) and `POST /risk-models/{id}/default`. Workspace Risks loads `GET /risk-models` and renders the active matrix axes dynamically.

## Risk record
calculated_likelihood
calculated_impact
calculated_score
override_likelihood
override_impact
override_score
final_score
override_reason
overridden_by
overridden_at
override_direction
level (computed, not stored)

Original calculated values are immutable history.

`POST /threat-models/{id}/risks` records a manual risk (`model.write`). Body: `title`, `likelihood`, `impact`, optional `threat_id` and `scenario_id`. Both axes must exist on the active risk model; the product is stored as calculated and final score with no override. A scenario must belong to this model; when `threat_id` is omitted it is copied from that scenario, and when both are set they must match. A threat without a scenario must belong to this model. The call does not create a finding or a revision. Audit action is `create` on resource `risk`.

## Override
`POST /risks/{id}/override` (`risk.override`) requires `likelihood`, `impact`, and `reason`. Both axes must belong to the active risk model -- the same check `create_risk` makes, so an out-of-matrix value is rejected rather than silently clamped. `override_direction` records `up` or `down`: a **downgrade** (the override scores below `calculated_score`) requires a non-blank reason, and an escalation is recorded with the same shape so the two directions stay comparable. The audit event carries the reason and the direction.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`. `PATCH /risks/{id}/status` advances the risk and appends a treatment-history row; `GET /risks/{id}/treatments` lists that history. Recording a strategy still sets the matching status (`mitigate`/`avoid`/`transfer` → `treatment_planned`, `accept` → `accepted`, `reject` → `rejected`). Canonical export includes that history under `security.treatments` and writes it back on import. Revision compare lists each treatment by its notes, or by strategy when notes are blank.

**Acceptance is a risk decision**, so it needs `risk.override` rather than the plain `model.write` a treatment otherwise needs, and it requires `notes` as its justification. That holds on both paths that can record it (`treat` with `strategy=accept`, and `PATCH /risks/{id}/status` with `accepted`), so the status endpoint is not a soft way past the guard. An acceptance can carry `accept_expires_at` (its review date); omitted means it never expires. Recording a treatment is audited as action `treat` on resource `risk`.

## Residual risk
Residual risk stays a human judgement recorded on the risk: the override is the justification, and the platform reports the state of the treatment chain rather than inventing a reduction formula.

## Treatment coverage
The documented flow runs `Risk -> Treatment -> Control -> Verification`, but a treatment records only a strategy and notes, and a control implementation links to a *threat*. Nothing joins a risk to a control directly, so "what mitigates this risk?" and "is that mitigation implemented?" had no answer.

`GET /threat-models/{id}/treatment-coverage` (`model.read`) derives it instead of storing a second link: a risk reaches its controls through the threat it came from, matching `control_implementations.threat_id` or any additional `threat_controls` link. For each risk the projection reports the latest recorded strategy, how many controls mitigate it, how many of those are currently `verified`, and whether the treatment is *unbacked* -- the latest strategy is `mitigate` while the parent threat has no control attached, so the claim has nothing behind it. `accept`, `avoid`, `transfer` and `reject` are decisions that do not depend on a control, so they are never flagged, and a risk whose `threat_id` is null simply has no mitigating controls to derive. The summary counts total risks, risks with no treatment recorded, unbacked mitigations, and risks with at least one verified control.

The projection is read-only and deliberately transitive: an explicit risk-control table could disagree with the threat-control relationship the platform already models and would give two ways to say the same thing. It does not change any score -- residual risk stays a human judgement recorded on the risk, so the platform reports the state of the treatment chain rather than inventing a reduction formula. Workspace shows the control count on each risk row, marks an unbacked mitigation, and repeats the derived state in the inspector.

## Matrix
Interactive matrix sized to the active model’s likelihood × impact axes, with live calculated/final score cell counts.
