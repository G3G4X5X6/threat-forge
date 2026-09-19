# Risk Engine

## Default
5×5 Likelihood × Impact (global seeded model `Default 5x5@1.0.0`).

## Extensibility
Multiple risk models are supported. Organizations can store additional matrices and set one as the **organization default**. When present, the org default overrides the global default for:

- Threat candidate / library accept scoring (`from_severity_with`)
- Risk override scoring (`score_with`)
- Analysis run `risk_model_version` label (`Name@version`)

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

Original calculated values are immutable history.

`POST /threat-models/{id}/risks` records a manual risk (`model.write`). Body: `title`, `likelihood`, `impact`, optional `threat_id` and `scenario_id`. Both axes must exist on the active risk model; the product is stored as calculated and final score with no override. A scenario must belong to this model; when `threat_id` is omitted it is copied from that scenario, and when both are set they must match. A threat without a scenario must belong to this model. The call does not create a finding or a revision. Audit action is `create` on resource `risk`.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`. `PATCH /risks/{id}/status` advances the risk and appends a treatment-history row; `GET /risks/{id}/treatments` lists that history. Recording a strategy still sets the matching status (`mitigate`/`avoid`/`transfer` → `treatment_planned`, `accept` → `accepted`, `reject` → `rejected`). Canonical export includes that history under `security.treatments` and writes it back on import. Revision compare lists each treatment by its notes, or by strategy when notes are blank.

## Treatment coverage
The documented flow runs `Risk -> Treatment -> Control -> Verification`, but a treatment records only a strategy and notes, and a control implementation links to a *threat*. Nothing joins a risk to a control directly, so "what mitigates this risk?" and "is that mitigation implemented?" had no answer.

`GET /threat-models/{id}/treatment-coverage` (`model.read`) derives it instead of storing a second link: a risk reaches its controls through the threat it came from, matching `control_implementations.threat_id` or any additional `threat_controls` link. For each risk the projection reports the latest recorded strategy, how many controls mitigate it, how many of those are currently `verified`, and whether the treatment is *unbacked* -- the latest strategy is `mitigate` while the parent threat has no control attached, so the claim has nothing behind it. `accept`, `avoid`, `transfer` and `reject` are decisions that do not depend on a control, so they are never flagged, and a risk whose `threat_id` is null simply has no mitigating controls to derive. The summary counts total risks, risks with no treatment recorded, unbacked mitigations, and risks with at least one verified control.

The projection is read-only and deliberately transitive: an explicit risk-control table could disagree with the threat-control relationship the platform already models and would give two ways to say the same thing. It does not change any score -- residual risk stays a human judgement recorded on the risk, so the platform reports the state of the treatment chain rather than inventing a reduction formula. Workspace shows the control count on each risk row, marks an unbacked mitigation, and repeats the derived state in the inspector.

## Matrix
Interactive matrix sized to the active model’s likelihood × impact axes, with live calculated/final score cell counts.
