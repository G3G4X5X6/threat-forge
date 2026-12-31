# Core workflow

Threat Forge moves a model from a drawn architecture to a publish decision. At every analytical step, the product produces **candidates or suggestions**. A person decides what becomes a formal threat.

<figure class="tf-figure" markdown="span">
  ![Core product flow](../assets/diagrams/core-flow.svg){ width="100%" style="width:100%;height:auto;" }
  <figcaption>From architecture through human review to report and release gate.</figcaption>
</figure>

## Two ways to say the same loop

**Engine path**

Threat Model → Architecture → Analysis Run → Rule Engine → Threat Candidate → Human Review → Threat → Threat Scenario → Risk → Treatment → Control → Verification.

**Product lifecycle**

Organization → Project → Threat Model → Architecture → Validate → Analyze → Review Candidates → Threat Scenarios → Risk → Treatment → Controls → Verification → Report.

```mermaid
flowchart TD
  M[Threat model] --> Arch[Architecture canvas]
  Arch --> V[Validate]
  V -->|errors block publish| Arch
  V --> An[Analyze · YAML packs]
  An --> Cand[Threat candidates]
  Cand --> Rev{Review}
  Rev -->|Accept| Th[Threat]
  Rev -->|Reject / Suppress| Dec[Decision + reason]
  Th --> Sc[Scenarios]
  Sc --> R[Risks]
  R --> T[Treatment]
  T --> C[Controls · verification]
  C --> Rep[Reports]
  Rep --> Gate[Release gate]
```

## 1. Model the architecture

Create a project and a threat model. Draw components, directed data flows, assets, data, and trust boundaries. The canonical model is the source of truth. The canvas is a view of that model.

A threat model can use a modeling profile: `sdl`, `web-api`, `cloud`, or `microservice`. The profile selects which built-in rule packs Analyze loads.

See [Architecture modeling](../guides/architecture-modeling.md).

## 2. Validate

Validation is separate from threat rules.

| Level | Meaning |
| --- | --- |
| Error | The model cannot safely be analyzed or published. |
| Warning | Suspicious or incomplete modeling. Does not block publish. |
| Info | Improvement suggestion. |

Publishing is refused while any validation error remains.

## 3. Analyze

Analyze evaluates the selected rule packs against the model. A rule hit becomes a **threat candidate**. It does not become a threat by itself.

Candidates keep the rule id, rule version, confidence, evidence, and affected elements, plus an explanation of the conditions that matched.

Attack-path reasoning may also suggest entry-to-asset paths with ATT&CK techniques. Paths are suggestions for review. No path creates a threat without human acceptance.

See [Rules and analysis](../guides/rules-and-analysis.md) and [Attack paths](../guides/attack-paths.md).

## 4. Review candidates

A reviewer accepts, rejects, or suppresses a candidate. Rejection and suppression require a reason. Accepting a candidate creates a formal threat.

A suppression can carry an expiry set on the Review tab. Once it passes, the candidate is pending review again in the Review tab, the Candidates queue, and reports. When a candidate whose suppression has expired is accepted or rejected, the earlier suppression expiry is cleared.

See [Reviewing candidates](../guides/review.md).

## 5. Risks, treatments, and controls

A threat can have scenarios, and scenarios can have risks. A risk is scored with DREAD, CVSS v3.1, or Likelihood × Impact. Treatment is mitigate, accept, avoid, transfer, or reject.

A mitigate risk closes once every linked control is settled: verified or not applicable. The product re-checks after a control is marked not applicable, deleted, or linked. Controls are verified with a recorded result. A pass is rejected when the catalog requires evidence and no evidence is linked.

Accepting a risk can record an optional review date. An expired acceptance blocks release when the model policy says so, returns to the Findings Center Risks queue, and counts in organization work hints.

See [Risks and controls](../guides/risks-and-controls.md).

## 6. Report and decide on release

Technical and executive reports are generated from the model. Technical reports include reasoned attack paths. The release gate answers whether the model may be published, using the policy stored on the model.

Findings and remediation marked `in_progress` stay in the Findings Center queues and org work counts, matching the release gate.

See [Reports](../guides/reports.md) and [Findings and release gate](../guides/findings-and-release-gate.md).
