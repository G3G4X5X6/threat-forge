# Methodology

STRIDE is the default method. It is represented through the generic taxonomy, library, and rule system.

Additional packs cover Core, Web, API, Cloud, Container, Microservice, and Identity security.

## STRIDE

- Spoofing
- Tampering
- Repudiation
- Information Disclosure
- Denial of Service
- Elevation of Privilege

STRIDE rules are element-aware rather than one-size-fits-all.

## Business logic

Authorization that fails at the object or function level, and multi-tenant boundaries, have their own rules rather than being folded into a general missing-authorization rule.

- `api.object-authorization-missing` — the endpoint records authorization but no ownership check.
- `api.function-authorization-missing` — the endpoint records authorization but no role or entitlement check on the privileged function.
- `api.cross-tenant-access` — the component serves multiple tenants and records no authorization.

These inputs default to "not recorded", so a blank field never produces a finding.

## Identity assets

The identity pack asks about credentials, keys, and privileges:

- A component holding a credential or key sends over a flow that is not encrypted.
- An internet-exposed component holds a privilege asset and records no ownership check.
- An internet-exposed component can reach a component that holds a credential or key.

These rules fire only when the model records the class.

## Taxonomy

Threats and controls can map to STRIDE, CWE, CAPEC, OWASP, ATT&CK, NIST, ISO, and custom taxonomy items.

## Analysis philosophy

Rules identify candidates. Candidates retain rule id, rule version, confidence, evidence, and affected elements. Human review determines formal threat status. Threat severity is separate from risk score.
