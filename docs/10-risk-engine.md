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

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`. `PATCH /risks/{id}/status` advances the risk and appends a treatment-history row; `GET /risks/{id}/treatments` lists that history. Recording a strategy still sets the matching status (`mitigate`/`avoid`/`transfer` → `treatment_planned`, `accept` → `accepted`, `reject` → `rejected`).

## Matrix
Interactive matrix sized to the active model’s likelihood × impact axes, with live calculated/final score cell counts.
