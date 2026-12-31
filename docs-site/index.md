---
title: Threat Forge
hide:
  - toc
---

# Threat Forge

<div class="tf-home-meta">
  <span class="tf-version">Current version: <strong>{{ current_version }}</strong></span>
  <a href="https://github.com/G3G4X5X6/threat-forge">GitHub repository</a>
  <a href="https://github.com/G3G4X5X6/threat-forge/releases">Releases</a>
</div>

**A security-engineer-first threat modeling IDE.**

Threat Forge takes a security engineer from an architecture model to reviewed threats, risks, controls, and reports. Analysis is driven by YAML rules. A rule produces a threat candidate, and that candidate becomes a threat only after a person reviews it.

<p lang="zh-Hans">专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。</p>

[Get started](getting-started/quick-start.md){ .md-button .md-button--primary }
[Core workflow](getting-started/workflow.md){ .md-button }
[Browse guides](guides/index.md){ .md-button }

<figure class="tf-figure" markdown="span">
  ![Core flow from architecture through human review to reports](assets/diagrams/core-flow.svg){ width="100%" style="width:100%;height:auto;" }
  <figcaption>Core flow: rules and attack paths produce candidates; a person reviews them before threats, risks, controls, and reports.</figcaption>
</figure>

## What you can do

<div class="grid cards" markdown>

-   :material-drawing-box: **Architecture canvas**

    ---

    Draw the system under review. The canonical model is the source of truth; the canvas is a view of that model.

-   :material-file-code: **YAML rules**

    ---

    Analyze with rule packs written in the built-in expression DSL, including `rule test` and `rule simulate`.

-   :material-account-check: **Human review**

    ---

    Candidates are accepted, rejected, or suppressed by a reviewer. Rules do not create threats on their own.

-   :material-graph: **Attack paths & ATT&CK**

    ---

    Entry-to-asset paths with ATT&CK techniques on each hop. Paths are suggestions for review, never auto-threats.

-   :material-import: **Imports & drafts**

    ---

    OpenAPI, Dockerfile, Kubernetes, OWASP Threat Dragon JSON, and CycloneDX / SPDX JSON SBOMs stage through import-draft review.

-   :material-robot: **Advisory AI Agent**

    ---

    The Agent tab can call existing engines and cite ids. It does not invent evidence and does not accept candidates.

-   :material-clipboard-list: **Findings Center**

    ---

    Queues for findings, risks, and remediation. Unfinished `in_progress` work stays visible and matches the release gate.

-   :material-file-document: **Reports & release gate**

    ---

    Technical and executive reports. The gate answers whether the model may be published under its policy.

</div>

## Highlights in the current version

| Area | What it does |
| --- | --- |
| Threat Dragon & SBOM | OWASP Threat Dragon JSON and CycloneDX / SPDX JSON SBOMs stage through the same import-draft path. Threat Dragon threats become **reviewable candidates only** — never auto-accepted threats or invented evidence. |
| Jira / GitLab | Connectors can **create a remote issue** when the operator supplies `THREAT_FORGE_SECRET_<REF>` for the connector `secret_ref`. The issue link is stored as a model reference. Missing credentials keep dry-run and return a clear error. This is not continuous remote-issue synchronization. |
| Deeper builtin rules | Four rules deepen coverage: `identity.missing-mfa`, `web.unauthenticated-admin-interface`, `api.missing-input-validation`, and `cloud.unrestricted-egress`. |
| Mitigate & acceptance | A mitigate risk closes when every linked control is settled (verified or not applicable). Acceptance can carry a review date; an expired acceptance returns to the Risks queue and can block release. |
| Presence | Collaboration is presence on the Activity tab over SSE, with the architecture lock still gating writes. This is not CRDT co-editing. |

## How analysis stays reviewable

```mermaid
flowchart LR
  A[Architecture] --> B[Analyze]
  B --> C[Threat candidates]
  C --> D{Human review}
  D -->|Accept| E[Threat]
  D -->|Reject / Suppress| F[Recorded decision]
  E --> G[Scenario · Risk · Control]
  G --> H[Report · Release gate]
```

Rules produce candidates. A person reviews each candidate before it becomes a threat. Attack paths are suggestions for that review. The local AI Agent is advisory: it can cite engine results, and it does not accept candidates.

Collaboration in the product is presence on the Activity tab (who is viewing or editing, over SSE). The architecture lock still gates writes. This is not CRDT co-editing.

Administration → Integrations holds Jira and GitLab connectors. Dry-run can pick findings or remediation from the inbox and build issue payloads. Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.

See [Reviewing candidates](guides/review.md), [Import and export](guides/import-export.md), and [Collaboration and integrations](guides/collaboration-and-integrations.md).

## Documentation map

| Section | What it covers |
| --- | --- |
| [Getting started](getting-started/index.md) | Run the product and follow the core flow |
| [Guides](guides/index.md) | Modeling, rules, review, risks, imports, reports, and release |
| [Reference](reference/index.md) | CLI, HTTP API, deployment, security, permissions |
| [Concepts](concepts/index.md) | Product overview, methodology, domain model, architecture, engines |

The source repository is [G3G4X5X6/threat-forge](https://github.com/G3G4X5X6/threat-forge).
