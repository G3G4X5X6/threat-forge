# Risk Engine

## Three methods
A risk is scored with one of three methods. The **risk model** the organization points itself at
decides which, and each scored risk records the method that produced its numbers, so a model change
re-labels bands without changing what the stored numbers mean.

| Method | `method` | Input (breakdown) | Score |
| --- | --- | --- | --- |
| DREAD (default) | `dread` | `damage`, `reproducibility`, `exploitability`, `affected_users`, `discoverability`, each 1–10 | the sum, 5–50 |
| CVSS v3.1 | `cvss_31` | the eight CVSS v3.1 base metrics | the published base score, 0.0–10.0, stored in tenths |
| Likelihood × Impact | `matrix` | `likelihood` and `impact`, each from the model's own axis | the product |

The three global models are seeded as `Default DREAD@1.0.0` (the platform default),
`CVSS v3.1 base@1.0.0`, and `Likelihood x Impact 5x5@1.0.0`. An organization stores its own model
for a method and sets it as the organization default, which is what overrides them.

### DREAD
The five factors and the official ladder: `5-14 low`, `15-24 medium`, `25-30 high`, `31+ critical`.

### CVSS v3.1
The eight base metrics are scored with the specification's own formula (section 7.1), including the
scope-dependent Privileges Required weights, the impact sub-score, and the Roundup to one decimal
place. The engine's unit tests pin the specification's worked examples (9.8, 6.1, 3.8, 6.9) against
their vectors. The severity ladder is the specification's table: `0.0-3.9 low`, `4.0-6.9 medium`,
`7.0-8.9 high`, `9.0-10.0 critical`.

The stored `calculated_score` is the base score in tenths (`round(base * 10)`, so 9.8 is 98), which
keeps the score column integral and the ladder comparable with the other methods. The breakdown
keeps the exact metric values, and the risk payload carries the canonical vector string
(`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) — as does the report line, so a reader can
reproduce the score rather than take it on trust. A vector with no impact sub-score is 0.0 whatever
the exploitability metrics say, as the specification requires.

### Likelihood × Impact
The score is the product of the two axes. The default ladder is the classic quarters of the product
range: a 5×5 reads `1-5 low`, `6-10 medium`, `11-15 high`, `16+ critical`, and a 3×3 scales the same
way to `1-1 low`, `2-3 medium`, `4-6 high`, `7+ critical`, so a small matrix can still reach
`critical`. An organization can supply its own `bands`.

## Bands
A model carries its own **score ladder**: ascending `bands` of `{max, level}` where every score up
to and including `max` reads as `level`. A definition without bands gets its method's own default
ladder.

The band is **computed on read**, never stored: risk payloads carry `level` derived from
`final_score` against the active model, so re-pointing an organization at another model re-labels
every existing risk. A ladder whose rows are unusable (blank level, no rows) falls back to the
method's ladder; stored bands are sorted, de-duplicated, and their last entry is treated as
open-ended so a score above every cutoff still has a level.

Because the three methods do not share a numeric scale, `level` — not a raw score — is what a gate,
a report, or a canvas overlay compares.

## The definition
`POST /risk-models` (`admin`) stores a definition naming the method:

```json
{"method": "dread"}
```

Other methods:

```json
{"method": "cvss_31"}
{"method": "matrix", "likelihood": [1, 2, 3, 4, 5], "impact": [1, 2, 3, 4, 5],
 "bands": [{"max": 5, "level": "low"}, {"max": 10, "level": "medium"}, {"max": 15, "level": "high"}]}
```

The definition is **normalized before it is stored**: the method's own factors and axes are filled
in where they are missing or unusable, and a missing ladder becomes the method's default. Storing
what the engine would actually use keeps the row from claiming one thing while scoring another. A
definition that names no method is read as DREAD, which is what the platform scored with before
there was a choice.

## Risk record
scoring_method
calculated_breakdown_json
calculated_score
override_breakdown_json
override_score
final_score
original_scoring_method / original_breakdown_json / original_score (the first score, after a re-score)
rescored_by / rescored_at
override_reason
overridden_by
overridden_at
override_direction
level (computed, not stored)
vector (computed from a CVSS breakdown)

Original calculated values are immutable history. `*_breakdown_json` holds the submitted breakdown
tagged with its method (`{"method": "dread", "factors": [...]}`, the eight CVSS metrics, or the two
axes), so the score can always be re-derived from it.

`POST /threat-models/{id}/risks` records a manual risk (`model.write`). Body: `title`, `breakdown`,
optional `threat_id` and `scenario_id`. The breakdown has to match the active model's method, every
value has to be inside that method's range, and a mismatch or an out-of-range value is a `400` that
names the offending input rather than a clamp: a stored score always equals the breakdown the
analyst submitted. The sum or product is stored as calculated and final score with no override. A
scenario must belong to this model; when `threat_id` is omitted it is copied from that scenario, and
when both are set they must match. A threat without a scenario must belong to this model. The call
does not create a finding or a revision. Audit action is `create` on resource `risk`.

## Rule-generated risks
A rule engine knows a candidate's severity, not a full breakdown. Accepting a candidate or
instantiating a library threat therefore derives a defensible starting point per method and records
it as *calculated*, not as a human judgement:

- **DREAD** — every factor is set to the severity's point on the 1–10 scale (critical 10, high 8,
  medium 6, low 4, otherwise 2), so the estimate never reads lower than the severity it came from.
- **Likelihood × Impact** — both axes take the middle of their own axis, so an accepted candidate
  does not arrive at either end of the matrix.
- **CVSS v3.1** — the impact metrics are ranked by severity (critical/high all High, medium
  Confidentiality High and the rest Low, otherwise all Low) with the most exposed exploitability
  reading (network, no privileges, no interaction).

The analyst reviews the result: a rule cannot see the scenario's damage, reproducibility, or
discoverability directly.

## Override
`POST /risks/{id}/override` (`risk.override`) requires `breakdown` and `reason`. The override keeps
the risk's own method: a breakdown for another method is rejected, because scoring a DREAD sum
against a CVSS base score would compare two different scales. Re-score the whole model instead. The
breakdown must satisfy the active model (the same check `create_risk` makes), so an out-of-range
value is rejected rather than silently clamped. `override_direction` records `up` or `down`: a
**downgrade** (the override scores below `calculated_score`) requires a non-blank reason, and an
escalation is recorded with the same shape so the two directions stay comparable. The audit event
carries the reason, the direction, and the method.

## Re-scoring
An override deliberately keeps the risk's own method, so a model change used to leave existing
risks un-editable: a DREAD risk could not be overridden at all while the organization scored with
CVSS, and the only way forward was to record a second risk and delete the first.

`POST /risks/{id}/rescore` (`risk.override`) is the explicit way to move a risk onto another
method. It takes a `breakdown`, an optional `risk_model_id` (omitted means the active organization
default), and an optional `keep_override`.

The **first** re-score records the old method, breakdown, and total in `original_scoring_method` /
`original_breakdown_json` / `original_score`, and later ones leave those alone — so `original_*`
always means "the first score", not "the previous one", and the promise that calculated values are
immutable history survives. Those columns are null until the first re-score, which is exactly what
"never re-scored" means, so an existing row needs no backfill. `rescored_by` / `rescored_at` record
the latest pass, and the audit event carries both methods and both totals.

An override is kept when it was made in the re-scored method; an override made in another method is
discarded and reported in `cleared_override_reason`, because carrying a figure from one scale onto
another would compare two different things. Asking to keep it across methods is a `400` rather than
a silent choice in either direction. The inspector offers the action whenever the risk's method and
the active model's differ, and shows what the risk was first scored with.

The history leaves the platform with the record: a canonical export carries `original_scoring_method`,
`original_breakdown`, `original_score`, `rescored_by` and `rescored_at`, and imports them back, so a
file an auditor reads states that a total was reached from another one rather than looking as though
it was recorded that way. An imported history is validated against **its own** method rather than the
model now in force — the whole reason the risk was re-scored is that the two differ. Reports render
it too (`Insider abuse score=9.8 … (first scored dread 26)`), printing the original on its own
method's scale.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject (`POST /risks/{id}/treat`). Lifecycle statuses are `open`, `in_review`, `treatment_planned`, `mitigated`, `verified`, `accepted`, `false_positive`, `rejected`, `deferred`. `PATCH /risks/{id}/status` advances the risk and appends a treatment-history row; `GET /risks/{id}/treatments` lists that history. Recording a strategy still sets the matching status (`mitigate`/`avoid`/`transfer` → `treatment_planned`, `accept` → `accepted`, `reject` → `rejected`). Closing a risk (`mitigated`, `verified`, `accepted`, `rejected`, or `false_positive`) resolves its accepted-candidate twin finding and unfinished remediation (`open` or `in_progress`); moving it back to open work reopens those twins. A `mitigate` risk in `treatment_planned` becomes `mitigated` once every control behind its threat is settled, where settled means `verified` or `not_applicable` (the same pair the release gate and controls inbox treat as closed). The check runs after a passing verification, after `mitigate` is recorded, after a control is patched to `not_applicable`, after a linked control is deleted, and after a control is linked to the threat, so the order of treatment and verification does not matter. A failed, implemented, or not-implemented control keeps the risk open, and a mitigation with no control behind it is never closed automatically. `avoid` and `transfer` are decisions that do not depend on controls; they stay `treatment_planned` until a person changes the lifecycle status. Canonical export includes that history under `security.treatments` and writes it back on import. Import, draft commit, template apply, and snapshot restore validate every imported risk status against the nine lifecycle statuses (`400` on unknown values) and enforce `risk.override` before writing anything: a caller without `risk.override` may re-import unchanged acceptances and score overrides that the target model already carries, but cannot accept a risk, introduce or alter a score override, or add, remove, or change an `accept` treatment or its review date (`403`). Revision compare lists each treatment by its notes, or by strategy when notes are blank.

**Acceptance is a risk decision**, so it needs `risk.override` rather than the plain `model.write` a treatment otherwise needs, and it requires `notes` as its justification. That holds on both paths that can record it (`treat` with `strategy=accept`, and `PATCH /risks/{id}/status` with `accepted`), so the status endpoint is not a soft way past the guard. An acceptance can carry `accept_expires_at` (its review date); omitted means it never expires. The review date must be a `YYYY-MM-DD` date or an RFC3339 timestamp and is stored as written; anything else is rejected with 400, on both accept paths and on model import, draft commit, snapshot restore, and template apply. The review date in force is the one on the latest treatment recorded for the risk, so accepting an expired risk again without `accept_expires_at` clears the earlier date instead of keeping it. When that date is in the past, the risk returns to the Findings Center Risks queue, blocks the release gate (when the model policy says so), and counts in dashboard `open_risks` so the Projects work hint matches. Recording a treatment is audited as action `treat` on resource `risk`.

## Residual risk
Residual risk stays a human judgement recorded on the risk: the override is the justification, and
the platform reports the state of the treatment chain rather than inventing a reduction formula.

## Treatment coverage
The documented flow runs `Risk -> Treatment -> Control -> Verification`, but a treatment records only a strategy and notes, and a control implementation links to a *threat*. Nothing joins a risk to a control directly, so "what mitigates this risk?" and "is that mitigation implemented?" had no answer.

`GET /threat-models/{id}/treatment-coverage` (`model.read`) derives it instead of storing a second link: a risk reaches its controls through the threat it came from, matching `control_implementations.threat_id` or any additional `threat_controls` link. For each risk the projection reports the latest recorded strategy, how many controls mitigate it, how many of those are currently `verified`, and whether the treatment is *unbacked* -- the latest strategy is `mitigate` while the parent threat has no control attached, so the claim has nothing behind it. `accept`, `avoid`, `transfer` and `reject` are decisions that do not depend on a control, so they are never flagged, and a risk whose `threat_id` is null simply has no mitigating controls to derive. The summary counts total risks, risks with no treatment recorded, unbacked mitigations, and risks with at least one verified control.

The projection is read-only and deliberately transitive: an explicit risk-control table could disagree with the threat-control relationship the platform already models and would give two ways to say the same thing. It does not change any score -- residual risk stays a human judgement recorded on the risk, so the platform reports the state of the treatment chain rather than inventing a reduction formula. Workspace shows the control count on each risk row, marks an unbacked mitigation, and repeats the derived state in the inspector.

## Admin and workspace
Admin → Risk models lists every model with its method, scope, and which one is the default. The
create buttons add an organization model for one of the three methods (DREAD, CVSS v3.1,
Likelihood × Impact) and can set it as the organization default in the same step; any row can be
promoted afterwards, including a seeded global one — selecting a global model copies it into the
organization, so the shared fallback is never edited. An organization's own model can be renamed
(a mistyped name is not permanent) and removed, except while it is the organization default: every
risk's band is read against that model, so removing it would quietly move the organization to the
fallback.

Workspace Risks renders the active model's own form: five DREAD factors with the live total and the
band it reads as, two axis selects for the matrix, or the eight CVSS base metric selects with the
vector they assemble and a **paste field** above them — a scanner hands over
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, not eight choices, so the field reads the vector
(case-insensitively, in any metric order, requiring every metric exactly once) and fills the
selects. A vector that cannot be read says why and leaves the selects alone rather than silently
becoming a different one; the engine re-reads and re-validates on submit either way. The table lists each risk's stored breakdown (a CVSS row as its vector, a CVSS
score in tenths), calculated total, final total with its band, and status, and can be narrowed to the
rows the gate would refuse over and to a single scoring method, with a running count of what is
shown. The inspector opens the override on the risk's own recorded breakdown, so saving it
unchanged is a no-op rather than a silent rescore.

## Migration note
The matrix columns are gone: `risks` carries `scoring_method`, `calculated_breakdown_json`,
`override_breakdown_json`, and the three scores, and the request bodies take `breakdown` rather than
`factors` or `likelihood`/`impact`. A file written before the platform carried a method is read as
DREAD. Stored scores are never reinterpreted across methods: a risk keeps the method it was scored
with, and only its band follows the active model's ladder.
