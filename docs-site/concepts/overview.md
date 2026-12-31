# Product overview

Threat Forge is a professional Security Engineering IDE focused on SDL, Web/API, and cloud-native or microservice scenarios.

The primary user is a security engineer. Secondary users are developers, architects, and red teams.

<figure class="tf-figure" markdown="span">
  ![Core flow](../assets/diagrams/core-flow.svg){ width="100%" style="width:100%;height:auto;" }
  <figcaption>Structured model first: analyze produces candidates; humans create threats.</figcaption>
</figure>

## Principles

1. Structured model first.
2. The canvas is a projection, never the source of truth.
3. Evidence-driven analysis.
4. Deterministic rules first.
5. Threat and risk are distinct.
6. Single binary and SQLite first.
7. Explainability and auditability are first-class.
8. High information density and engineer-first UX.

## Lifecycle

Organization → Project → Threat Model → Architecture → Validate → Analyze → Review Candidates → Threat Scenarios → Risk → Treatment → Controls → Verification → Report.

```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> InReview: submit
  InReview --> Approved: approve
  Approved --> Published: publish
  Published --> Archived: archive
  InReview --> Draft: return
  Approved --> InReview: reopen
```

## Lifecycle states

- Threat model: Draft → In Review → Approved → Published → Archived.
- Threat candidate: Candidate → Accepted, Rejected, or Suppressed.
- Risk: Open → In Review → Treatment Planned → Mitigated → Verified, plus Accepted, False Positive, Rejected, and Deferred.
- Control implementation: Not Implemented → Partially Implemented → Implemented → Verified or Not Applicable.

## What stays reviewable

| Source | Product behavior |
| --- | --- |
| YAML rules | Produce candidates only |
| Attack paths | Suggestions for review |
| Threat Dragon import | Threats become candidates only |
| Local AI Agent | Advisory; cites engines; does not accept |
| Presence | Who is viewing/editing — not CRDT co-editing |

Current version: **{{ current_version }}**.
