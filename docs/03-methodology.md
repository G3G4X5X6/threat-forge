# Threat Modeling Methodology

## v1 methods
STRIDE is the default method and is represented through the generic taxonomy/library/rule system. Additional packs cover Core, Web, API, Cloud, Container and Microservice security. Cloud Analyze adds encryption-at-rest, exposed queues, and zone membership; Container Analyze adds host-network workloads. Web Analyze adds CSRF and insecure cookies; API Analyze adds missing authorization after authentication; Microservice Analyze adds missing mTLS in addition to unauthenticated mesh spoofing. Public stores and privileged processes remain STRIDE rules so every kit that loads stride can flag them once. An internet-exposed component that can reach restricted data within three flow hops is also a STRIDE information-disclosure candidate, separate from a component that is itself linked to that data. A flow marked high integrity without authentication is a STRIDE tampering candidate. A high-availability flow whose target is not internet exposed and has no rate limiting is a STRIDE denial-of-service candidate, separate from the internet-entry rate-limit rule.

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
