---
title: Threat Forge
hide:
  - toc
---

# Threat Forge

<div class="tf-home-meta">
  <span class="tf-version">Current version: <strong>{{ current_version }}</strong></span>
  <a href="https://github.com/G3G4X5X6/threat-forge">GitHub repository</a>
</div>

**A security-engineer-first threat modeling IDE.**

Threat Forge takes a security engineer from an architecture model to reviewed threats, risks, controls, and reports. Analysis is driven by YAML rules. A rule produces a threat candidate, and that candidate becomes a threat only after a person reviews it.

<p lang="zh-Hans">专业、安全工程师优先的 Web SaaS / 单机 Security Engineering IDE。</p>

[Get started](getting-started/quick-start.md){ .md-button .md-button--primary }
[Read the workflow](getting-started/workflow.md){ .md-button }
[Browse the documentation](guides/index.md){ .md-button }

## What you can do

- **Architecture canvas.** Draw the system under review. The canonical model is the source of truth; the canvas is a view of that model.
- **YAML rules.** Analyze the model with rule packs written in the built-in expression DSL, including `rule test` and `rule simulate`.
- **Human review of threat candidates.** Candidates are accepted, rejected, or suppressed by a reviewer. Rules do not create threats on their own.
- **Deterministic attack paths.** Entry-to-asset paths over the architecture graph, with ATT&CK techniques inferred on each hop. Paths are suggestions for review.
- **ATT&CK Attack View.** Coverage matrix, Navigator export, and path-linked highlighting.
- **Code-to-threat-model drafts.** OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML can produce a canonical architecture draft, which still goes through import review before it is committed.
- **Local advisory AI Agent.** The Agent tab can call the existing engines and cite rule, element, and path ids. It does not invent evidence, and it does not accept candidates.
- **Reports.** Technical and executive reports, including Markdown, HTML, and PDF.
- **Findings Center.** Queues for candidates, controls, risks, findings, and remediation.

## How analysis stays reviewable

Rules produce candidates. A person reviews each candidate before it becomes a threat. Attack paths are suggestions for that review. The local AI Agent is advisory: it can cite engine results, and it does not accept candidates.

Collaboration in the product is presence on the Activity tab (who is viewing or editing, over SSE). The architecture lock still gates writes. This is not CRDT co-editing.

Administration → Integrations holds Jira and GitLab connectors. Dry-run can pick findings or remediation from the inbox and build issue payloads. Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.

## Documentation

| Section | What it covers |
| --- | --- |
| [Getting started](getting-started/index.md) | Run the product and follow the core flow |
| [Guides](guides/index.md) | Modeling, rules, review, risks, imports, reports, and release |
| [Reference](reference/index.md) | CLI, HTTP API, deployment, security, permissions |
| [Concepts](concepts/index.md) | Product overview, methodology, domain model, architecture, engines |

The source repository is [G3G4X5X6/threat-forge](https://github.com/G3G4X5X6/threat-forge).
