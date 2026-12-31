# Rules and analysis

Analysis is driven by YAML rules. A rule produces a threat candidate. That candidate becomes a threat only after a person reviews it.

```mermaid
flowchart LR
  Pack[Rule packs / profile] --> Run[Analyze job]
  Model[Canonical architecture] --> Run
  Run --> Hit[Rule hit]
  Hit --> Cand[Threat candidate]
  Cand --> Human{Human review}
  Human -->|Accept| Threat[Formal threat]
  Human -->|Reject / Suppress| Dec[Recorded decision]
```

## Expression language

Rules use a built-in boolean expression language: comparisons, `and`/`or`/`not`, and field paths. This is not Google CEL. Rule `conditions[].expr` strings are evaluated by the platform expression evaluator.

```yaml
id: api.missing-authentication
version: 1.0.0
scope:
  primary: api_endpoint
match:
  element_type: api_endpoint
conditions:
  all:
    - expr: element.internet_exposed == true
    - expr: element.authentication.required == false
threat:
  library_id: missing-authentication
  severity: high
evidence:
  template: "{{element.name}} is internet exposed and does not require authentication."
recommendations:
  - control_id: authentication-required
```

Expressions read a controlled context: the element, flows, boundary, assets, data, model, project, and tags. There is no arbitrary database access and no free-form graph query language.

A rule scope may set `max_depth` (default 3, clamped to 1–3). Analyze walks directed flows upstream and downstream from the matched element and does not follow cycles.

## Packs and profiles

Built-in packs include Core, Web, API, Cloud, Container, Microservice, STRIDE, and Identity. The identity pack loads with every kit.

| Profile | Packs |
| --- | --- |
| `sdl` | core + stride + attack (mesh spoofing excluded) |
| `web-api` | core + stride + web + api + attack |
| `cloud` | core + stride + cloud + container + attack |
| `microservice` | core + stride + api + container + microservice + attack |
| unset | full builtin pack |

The `attack` pack is reserved for organization-published ATT&CK-specific rules. Built-in ATT&CK mappings live on existing libraries and rules, and they are evidence-bound.

Organization-published rule versions are merged into Analyze in addition to the profile packs. Published rule versions are immutable. Publishing requires `rule.publish`.

## Deeper builtin coverage

Four builtin rules deepen identity, web admin, API validation, and cloud egress coverage:

| Rule id | Fires when | Severity |
| --- | --- | --- |
| `identity.missing-mfa` | An internet-exposed element requires authentication but does not record MFA | high |
| `web.unauthenticated-admin-interface` | An internet-exposed admin interface does not record authentication | critical |
| `api.missing-input-validation` | An internet-exposed element does not record input validation | high |
| `cloud.unrestricted-egress` | An element records unrestricted egress | medium |

Each rule ships with fixtures, library items, and control recommendations. Like every other rule, a hit is only a **candidate** until a person reviews it.

## Test and simulate

`rule test` runs positive, negative, and regression checks. `rule simulate` evaluates a rule against a model without inserting candidates.

`POST /api/v1/rules/simulate` evaluates `yaml_text`, or a stored rule version, against a threat model's canonical architecture and returns hits without inserting candidates.

Every built-in rule is expected to fire on a positive fixture and stay silent on a negative one.

## When analysis runs

Manual, API, and CLI Analyze are always available. A per-model analysis policy can also enqueue the same job on architecture save, on publish, or on a schedule of 1–168 hours. The default policy leaves those automatic triggers off.

## Rule exceptions

A model rule exception records a rule id, a required reason, and an optional expiry. While the exception is active, later Analyze runs skip new candidates for that rule. It does not delete pending candidates already stored.

An expiry can be a `YYYY-MM-DD` date, valid through that UTC day, or an RFC3339 timestamp. The exception can be edited in place. File Analyze has no stored model, so exceptions apply to stored-model runs.

## What a candidate keeps

A candidate keeps rule id, rule version, rule pack version, source, confidence, severity, affected elements, evidence, and recommendations. Equivalent findings share a deterministic fingerprint, while rule sources and evidence remain traceable.

For every candidate, review can show the rule, scope, evaluated conditions, actual values, traversal, evidence, and recommendation. Blank recommendation entries are omitted. The product does not invent missing advice.
