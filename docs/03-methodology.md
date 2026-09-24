# Threat Modeling Methodology

## v1 methods
STRIDE is the default method and is represented through the generic taxonomy/library/rule system. Additional packs cover Core, Web, API, Cloud, Container and Microservice security. Cloud Analyze adds encryption-at-rest, exposed queues, zone membership, and missing network policy; Container Analyze adds host-network workloads, containers running as root, writable container root filesystems, and images not pinned by digest. Web Analyze adds CSRF, insecure cookies, debug error detail, and wildcard CORS; API Analyze adds missing authorization after authentication, and the remaining OWASP API Security Top 10 (2023) controls — excessive data exposure, unrestricted resource consumption, server-side request forgery from a caller-supplied URL, unsafe third-party API consumption, and deprecated versions still exposed. Microservice Analyze adds missing mTLS in addition to unauthenticated mesh spoofing. Public stores and privileged processes remain STRIDE rules so every kit that loads stride can flag them once. An internet-exposed component that can reach restricted data within three flow hops is also a STRIDE information-disclosure candidate, separate from a component that is itself linked to that data. A flow marked high integrity without authentication is a STRIDE tampering candidate. A high-availability flow whose target is not internet exposed and has no rate limiting is a STRIDE denial-of-service candidate, separate from the internet-entry rate-limit rule.

Method coverage is measured, not assumed: every builtin rule must fire on a positive fixture and stay silent on a negative one, and must reference a seeded threat library and control (`tests/rules.rs`). A rule whose OWASP item, CWE, or STRIDE category cannot be evidenced does not ship.

## Business logic and abuse cases
STRIDE alone reaches technical threats. Authorization that fails at the object or function level, and multi-tenant boundaries, are business-logic threats the flow calls out separately, so they have their own rules rather than being folded into `api.missing-authorization` (which only asks whether an authenticated interface records authorization at all):

- `api.object-authorization-missing` (OWASP API1, CWE-639) — the endpoint records authorization but no ownership check, so a client-supplied object id is trusted.
- `api.function-authorization-missing` (OWASP API5, CWE-285) — the endpoint records authorization but no role or entitlement check on the privileged function.
- `api.cross-tenant-access` (OWASP API1, CWE-566) — the component serves multiple tenants and records no authorization at all.

The inputs they read (`authorization.object_level`, `authorization.function_level`, `tenancy.multi_tenant`) are recorded per element in the inspector, and all three default to "not recorded", so a blank field never produces a finding.

## Identity assets
The `identity` pack loads with every kit, because every model has credentials, keys, and privileges. It asks the questions the asset classes exist for:

- `identity.credential-in-transit-unprotected` — a component holding a credential or key sends over a flow that is not encrypted.
- `identity.privilege-escalation-unverified-authorization` — an internet-exposed component holds a privilege asset and records no ownership check, so holding the privilege is enough to use it.
- `identity.credential-reachability` — an internet-exposed component can reach a component that holds a credential or key within the rule's traversal depth.

They read the inventory-derived inputs in `docs/11`, so they only fire when the model records the class.

## STRIDE
- Spoofing
- Tampering
- Repudiation
- Information Disclosure
- Denial of Service
- Elevation of Privilege

STRIDE rules are element-aware rather than one-size-fits-all.

## Generic taxonomy
Threats and controls can map to CWE, CAPEC, OWASP, ATT&CK, NIST, ISO and Custom taxonomy items.

ATT&CK Enterprise is first-class: the instance catalog (tactics, techniques, sub-techniques) lives in `taxonomy_items` with scheme `ATT&CK`. Analyze attaches evidence-bound ATT&CK keys onto candidates. The Workspace matrix is coverage of those mappings, not automatic attack-path reasoning.

## Analysis philosophy
Rules identify candidates. Candidates retain rule ID, rule version, confidence, evidence and affected elements. Human review determines formal Threat status. Threat severity is separate from Risk score.
