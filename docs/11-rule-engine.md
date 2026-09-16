# Rule Engine

## v1
YAML DSL + CEL. Advanced plugin rules via WASM/Rhai are extension points.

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
Configurable maximum depth; default 3. No arbitrary database access from CEL. Complex graph queries use approved query functions.

## Execution
Manual, save, publish, scheduled, API and CLI triggers are configurable by Analysis Policy.

## Rule packs
Core, Web, API, Cloud, Container and STRIDE. STRIDE packs include spoofing at unauthenticated entry, unauthenticated service-to-service calls, repudiation when audit logging is missing, and denial of service when rate limiting is missing on internet-facing processes.

Cloud, Container and API packs bind public stores, privileged workloads, and mass assignment to matching library items and controls so accepted candidates keep Threat / Control identity.

## Lifecycle
Draft → Testing → Review → Published → Deprecated → Archived. Published versions are immutable.

## Tests
Positive, negative and regression tests. Simulation is read-only.
