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
Controlled context includes element, source, target, incoming/outgoing flows, boundary, assets, data, model, project and tags. `model.project.id` and `model.project.name` come from the owning project when Analyze loads a stored model. `model.project_id` remains. A file or snapshot without a project leaves both null, so an expression such as `model.project.name == "Payments"` does not match. Builtin rules do not key off the project name.

## Traversal
Each rule scope may set `max_depth` (default 3, clamped to 1–3). Analyze walks directed flows upstream and downstream from the matched element, stops at that depth, and does not follow cycles. The element context records `traversal.nodes` (`id`, `name`, `type`, `depth`, `direction`, linked data/assets/boundaries) and `reaches_restricted_data` when any reached node, other than the element itself, is linked to confidential, restricted, secret, or high data, or sits on a flow whose `data_ids` reference such a record. The element's own `handles_restricted_data` flag stays limited to inventory linked directly to that element, so a flow-carried record does not pretend the element stores it. Expressions only read that recorded context. There is no arbitrary database access and no free-form graph query language.

Element rule inputs are booleans on `element` or the element's `properties`. A control that a well-built interface is expected to have (`csrf_protection`, `secure_cookies`, `mtls`, `authorization.required`, `request_size_limit`, `response_filtering`, `url_allowlist`, `response_validation`, `readonly_rootfs`) defaults to `true`, so its rule fires only when the modeler records the control as missing. A risk indicator (`internet_exposed`, `public`, `privileged`, `host_network`, `mass_assignment`, `audit_logging`, `rate_limiting`, `fetches_user_url`, `third_party_api`, `debug_errors`, `cors_wildcard`, `run_as_root`) defaults to `false`, so nothing is inferred from a blank field. Both directions follow the same principle: a rule never invents a conclusion the model did not record.

## Inventory-derived inputs
The asset and data inventory is part of the evaluation context, so a rule can ask what a component holds as well as how it is built. The expression language has no array indexing and no functions, so the platform derives scalars rather than exposing lists:

- `element.handles_restricted_data` -- a linked (or flow-carried) record is classified `confidential`/`restricted`/`secret`/`high`, has a `high` CIA expectation, or is a `credential`, `key`, or `privilege`. Both data objects and assets feed this.
- `element.holds_credential` -- the element holds an asset of class `credential` or `key`.
- `element.holds_privilege` -- the element holds an asset of class `privilege`.
- `element.asset_classes` -- the classes present, for a rule that only needs to know one exists.
- `element.reaches_credential` -- the traversal reached a component holding a credential or key, and the element itself does not.
- Reachability walks carry the same derived values for every node they visit.

A credential is not merely readable data and a privilege is not a credential (`docs/03` names them separately), which is why the classes exist instead of folding everything into `classification`.

## Business-logic inputs
Endpoint authorization is not object-level authorization and neither is a privilege boundary, so each is recorded on its own and `docs/03` gives the three their own rules:

- `authorization.object_level` -- the interface resolves the object from the authenticated subject instead of trusting a client-supplied id (`api.object-authorization-missing`, OWASP API1).
- `authorization.function_level` -- the privileged function checks the caller's role or entitlement (`api.function-authorization-missing`, OWASP API5).
- `tenancy.multi_tenant` -- the component serves more than one tenant, which is a boundary to model rather than a control (`api.cross-tenant-access`).

All three default to "not recorded", so a blank field never produces a finding; the inspector exposes them on the interfaces that can carry them.

`stride.disclosure-reachable-restricted-data` fires when an internet-exposed process, application, API, or microservice does not itself hold restricted data but can reach some within that depth. Accepting it records control `isolate-restricted-data`. It uses library `reachable-restricted-data` and does not invent an ATT&CK technique. A direct link on the exposed element remains `stride.disclosure-restricted-data` only.

## Execution
Manual, API and CLI Analyze are always available. Per-model Analysis Policy (`PUT /threat-models/{id}/analysis-policy`) can also enqueue the same job on architecture save, on publish, or every `schedule_hours` (1–168). Policy-triggered runs use `wait=false` and skip if a claimable analysis is already queued or running. Default policy is all off.

## Rule packs
Core, Web, API, Cloud, Container and STRIDE. Core includes unencrypted data flows, unencrypted flows that carry classified data (`flow.classified`, high, not also the generic unencrypted-flow rule), and unencrypted trust-boundary crossings. STRIDE packs include spoofing at unauthenticated entry, unauthenticated service-to-service calls, repudiation when audit logging is missing, denial of service when rate limiting is missing on internet-facing processes, denial of service when a high-availability flow reaches a target that is not internet exposed and has no rate limiting, tampering when an internet-facing process allows mass assignment, tampering when a high-integrity flow does not require authentication, information disclosure when a data store is public or when an internet-exposed component is linked to restricted data, information disclosure when an internet-exposed component can reach restricted data within `max_depth`, and elevation of privilege when a process or workload is privileged.

`stride.tampering-mass-assignment`, `stride.disclosure-public-data-store`, and `stride.elevation-privileged-workload` live in the stride pack (formerly `api.mass-assignment`, `cloud.public-data-store`, `container.privileged-workload`). Kits that already load stride therefore also match those flags: Web/API gains public stores and privileged processes; Cloud gains mass assignment; Microservice gains public stores. Each switch still yields one Candidate. Builtin `cloud` and `container` packs add independent evidence-bound rules that those retired ids did not cover: unencrypted data stores, internet-exposed unauthenticated queues, workloads/stores/queues outside a trust zone, and host-network workloads. They do not reintroduce `cloud.public-data-store` or `container.privileged-workload`. Builtin `web` and `api` packs add CSRF, insecure cookies, and missing authorization (after authentication is already required). Builtin `microservice` pack adds missing mTLS. `web.missing-csrf-protection` binds library `missing-csrf-protection`, not the authentication library, so CSRF does not inherit T1190.

Builtin `api`, `web` and `container` packs also cover the remaining OWASP API Security Top 10 (2023) items that the authentication, authorization and mass-assignment rules did not reach: `api.excessive-data-exposure` (API3, `response_filtering`), `api.unrestricted-resource-consumption` (API4, `request_size_limit`), `api.ssrf-user-url-fetch` (API7, `fetches_user_url` with no `url_allowlist`), `api.unsafe-third-party-consumption` (API10, `third_party_api` with no `response_validation`), `api.deprecated-version-exposed` (API9, `deprecated`), plus `web.debug-errors-exposed` and `web.permissive-cors` (API8, `debug_errors` and `cors_wildcard`). Container and cloud hardening adds `container.root-user` (`run_as_root`), `container.writable-root-filesystem` (`readonly_rootfs`), `container.mutable-image-tag` (`image_pinned`) and `cloud.missing-network-policy` (`network_policy`), alongside the existing host-network and privileged-workload rules. Each of these binds a dedicated threat library and a control catalog entry, so accepting a candidate records a mapped CWE, OWASP and (where applicable) STRIDE key rather than a generic one. `container.mutable-image-tag` maps to CWE-494 and `cloud.missing-network-policy` to CWE-923; both default `true` because they describe a control a hardened workload is expected to have.

## Rule regression matrix
`tests/rules.rs` is the oracle for the builtin packs. Every rule must have exactly one positive fixture that fires and one negative fixture that stays silent; a rule without a pair, a fixture naming an unknown rule, or a negative fixture that fires all fail the suite. Three further guards keep the packs honest: the sorted rule id list is frozen (rule ids are persisted in `rule_exceptions` and hashed into candidate fingerprints, so a rename would silently orphan stored review decisions), every rule must resolve to a pack that at least one kit profile loads, and every `threat.library_id` and recommended `control_id` must resolve to a row the seed created. Adding a rule therefore means adding its fixture pair, its library item, its control, and its id to the snapshot in the same change.

## Modeling profiles
Analyze selects embedded rule packs from the threat model `profile` (modeling kit). Element context includes linked `assets`, `data`, `boundaries`, and `handles_restricted_data` (true when a linked data object's sensitivity or classification is confidential, restricted, secret, or high). `stride.disclosure-restricted-data` fires only when that flag is true and the component is internet exposed. Accepting it records control `isolate-restricted-data`. The recorded recommendation is that same control. It does not inherit an ATT&CK technique.

- `sdl` → core + stride + attack (mesh spoofing excluded)
- `web-api` → core + stride + web + api + attack
- `cloud` → core + stride + cloud + container + attack
- `microservice` → core + stride + api + container + microservice + attack (includes mesh spoofing)
- unset → full builtin pack

`stride.spoofing-unauthenticated-mesh` belongs to the microservice pack even though its id starts with `stride.`. Analysis runs and candidates record the selected packs as `rule_pack_version` (for example `core@1.0.0+stride@1.0.0+attack@1.0.0`). The `attack` pack is reserved for org-published ATT&CK-specific rules; builtin mappings live on existing libraries/rules. Analyze merges library taxonomy with optional `threat.taxonomy` onto `threat_candidates.taxonomy_json`. Mappings are evidence-bound (for example public unauthenticated entry → T1190; mesh spoofing does not inherit T1190 from the shared `spoofing-entry` library).

Organization-published rule versions (`POST /rule-versions` then `POST /rule-versions/{id}/publish`) are merged into Analyze in addition to the profile packs; the pack version string gains `+org@published`.

A model rule exception (`POST /threat-models/{id}/rule-exceptions`, `threat.review`) records `rule_id`, a required reason, and an optional `expires_at` as a `YYYY-MM-DD` date (valid through that UTC day) or an RFC3339 timestamp. Analyze skips hits for that rule while the exception is active (`expires_at` null or still in the future) and records `skipped_by_exception` on the run summary. The same run still stores each skipped hit in `analysis_results` with disposition `skipped_exception`, and keeps recorded hits as `recorded`. `GET /analysis-runs/{id}/results` lists them. It does not delete pending candidates already stored. A second exception for the same rule on the same model is rejected. `PATCH /rule-exceptions/{id}` changes the reason or expiry of an active or expired exception in place (`expires_at` null or blank clears it), so it does not have to be deleted and recorded again; reviving an expired row is refused with 409 while another active exception exists for the same rule. `DELETE /rule-exceptions/{id}` removes it. File Analyze has no stored model, so exceptions apply only to stored-model runs (HTTP Analyze and Analysis Policy). Creating or deleting an exception is a routine audit event on resource `rule_exception`. Technical reports list active exceptions (rule id, reason, expiry) so a suppressed rule is visible even when it produced no candidate.

## Lifecycle
Draft → Published (v1). Published versions are immutable. `rule.publish` permission is required to publish.

## Tests
Positive, negative and regression tests. Simulation is read-only.

The builtin packs are covered by the rule regression matrix in `tests/rules.rs` (see above), in addition to the per-rule unit tests in `src/engines/rule.rs` that assert the specific severity, STRIDE category, library and recommended control of a hit.

`POST /api/v1/rules/simulate` evaluates `yaml_text` (or a stored `rule_version_id`) against a threat model's canonical architecture and returns hits without inserting candidates. Admin Rule versions UI exposes Simulate against a selected model. CLI `rule simulate` remains available for offline files.
