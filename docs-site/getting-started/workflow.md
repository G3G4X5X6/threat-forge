# Core workflow

The product flow is:

Threat Model → Architecture → Analysis Run → Rule Engine → Threat Candidate → Human Review → Threat → Threat Scenario → Risk → Treatment → Control → Verification.

The lifecycle in the product overview is:

Organization → Project → Threat Model → Architecture → Validate → Analyze → Review Candidates → Threat Scenarios → Risk → Treatment → Controls → Verification → Report.

## 1. Model the architecture

Create a project and a threat model. Draw components, directed data flows, assets, data, and trust boundaries. The canonical model is the source of truth. The canvas is a view of that model.

A threat model can use a modeling profile: `sdl`, `web-api`, `cloud`, or `microservice`. The profile selects which built-in rule packs Analyze loads.

## 2. Validate

Validation is separate from threat rules. Errors mean the model cannot safely be analyzed or published. Warnings describe suspicious or incomplete modeling. Info is an improvement suggestion.

Publishing is refused while any validation error remains. Warnings do not block publish.

## 3. Analyze

Analyze evaluates the selected rule packs against the model. A rule hit becomes a threat candidate. It does not become a threat by itself.

Candidates keep the rule id, rule version, confidence, evidence, and affected elements, plus an explanation of the conditions that matched.

## 4. Review candidates

A reviewer accepts, rejects, or suppresses a candidate. Rejection and suppression require a reason. Accepting a candidate creates a formal threat.

A suppression can carry an expiry set on the Review tab. Once it passes, the candidate is pending review again in the Review tab, the Candidates queue, and reports. When a candidate whose suppression has expired is accepted or rejected, the earlier suppression expiry is cleared.

## 5. Risks, treatments, and controls

A threat can have scenarios, and scenarios can have risks. A risk is scored with DREAD, CVSS v3.1, or Likelihood × Impact. Treatment is mitigate, accept, avoid, transfer, or reject.

A mitigate risk closes once every linked control is settled: verified or not applicable. Controls are verified with a recorded result. A pass is rejected when the catalog requires evidence and no evidence is linked.

## 6. Report and decide on release

Technical and executive reports are generated from the model. The release gate answers whether the model may be published, using the policy stored on the model.

See [Reviewing candidates](../guides/review.md), [Risks and controls](../guides/risks-and-controls.md), and [Findings and release gate](../guides/findings-and-release-gate.md).
