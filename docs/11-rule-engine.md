# Rule Engine

## v1
YAML DSL with a built-in boolean expression language (`engines/expr`: comparisons, `and`/`or`/`not` and `&&`/`||`/`!`, field paths). This is **not** Google CEL; rule `conditions[].expr` strings are evaluated by the platform expression evaluator. Advanced plugin rules via WASM/Rhai remain extension points.

## Rule structure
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

## Context
Controlled context includes element, source, target, incoming/outgoing flows, boundary, assets, data, model, project and tags.

## Traversal
Configurable maximum depth; default 3. Expression evaluation has no arbitrary database access. Complex graph queries use approved query functions.

## Execution
Manual, API and CLI Analyze are always available. Per-model Analysis Policy (`PUT /threat-models/{id}/analysis-policy`) can also enqueue the same job on architecture save, on publish, or every `schedule_hours` (1–168). Policy-triggered runs use `wait=false` and skip if a claimable analysis is already queued or running. Default policy is all off.

## Rule packs
Core, Web, API, Cloud, Container and STRIDE. STRIDE packs include spoofing at unauthenticated entry, unauthenticated service-to-service calls, repudiation when audit logging is missing, denial of service when rate limiting is missing on internet-facing processes, tampering when an internet-facing process allows mass assignment, information disclosure when a data store is public, and elevation of privilege when a process or workload is privileged.

`stride.tampering-mass-assignment`, `stride.disclosure-public-data-store`, and `stride.elevation-privileged-workload` live in the stride pack (formerly `api.mass-assignment`, `cloud.public-data-store`, `container.privileged-workload`). Kits that already load stride therefore also match those flags: Web/API gains public stores and privileged processes; Cloud gains mass assignment; Microservice gains public stores. Each switch still yields one Candidate. Builtin `cloud` and `container` packs add independent evidence-bound rules that those retired ids did not cover: unencrypted data stores, internet-exposed unauthenticated queues, workloads/stores/queues outside a trust zone, and host-network workloads. They do not reintroduce `cloud.public-data-store` or `container.privileged-workload`. Builtin `web` and `api` packs add CSRF, insecure cookies, and missing authorization (after authentication is already required). Builtin `microservice` pack adds missing mTLS. `web.missing-csrf-protection` binds library `missing-csrf-protection`, not the authentication library, so CSRF does not inherit T1190.

## Modeling profiles
Analyze selects embedded rule packs from the threat model `profile` (modeling kit):

- `sdl` → core + stride + attack (mesh spoofing excluded)
- `web-api` → core + stride + web + api + attack
- `cloud` → core + stride + cloud + container + attack
- `microservice` → core + stride + api + container + microservice + attack (includes mesh spoofing)
- unset → full builtin pack

`stride.spoofing-unauthenticated-mesh` belongs to the microservice pack even though its id starts with `stride.`. Analysis runs and candidates record the selected packs as `rule_pack_version` (for example `core@1.0.0+stride@1.0.0+attack@1.0.0`). The `attack` pack is reserved for org-published ATT&CK-specific rules; builtin mappings live on existing libraries/rules. Analyze merges library taxonomy with optional `threat.taxonomy` onto `threat_candidates.taxonomy_json`. Mappings are evidence-bound (for example public unauthenticated entry → T1190; mesh spoofing does not inherit T1190 from the shared `spoofing-entry` library).

Organization-published rule versions (`POST /rule-versions` then `POST /rule-versions/{id}/publish`) are merged into Analyze in addition to the profile packs; the pack version string gains `+org@published`.

## Lifecycle
Draft → Published (v1). Published versions are immutable. `rule.publish` permission is required to publish.

## Tests
Positive, negative and regression tests. Simulation is read-only.

`POST /api/v1/rules/simulate` evaluates `yaml_text` (or a stored `rule_version_id`) against a threat model's canonical architecture and returns hits without inserting candidates. Admin Rule versions UI exposes Simulate against a selected model. CLI `rule simulate` remains available for offline files.
