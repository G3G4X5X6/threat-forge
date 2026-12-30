# Reports

Threat Forge generates an executive report and a technical report.

## Snapshot binding

Every generated report records the model revision, rule pack version, rule versions, risk model version, control pack version, and analysis run. That makes a stored result reproducible and explainable.

## Formats

The pipeline is: report request → structured report model → template engine → Markdown or HTML → optional PDF.

Markdown and HTML are stored as the report body. PDF is rendered on demand from that stored body by `GET /reports/{id}/pdf`. A stored report can be opened again by anyone who can read the model.

HTML reports can include the architecture SVG. Markdown reports keep the text inventory.

## What the reports list

Technical reports include the reasoned attack paths. They list findings, controls, formal threats, scenarios, and pending threat candidates, using stored evidence and recommendations. They list active rule exceptions, so a skipped rule is visible even when it produced no candidate. Expired exceptions are omitted.

When a threat still points at a candidate, the line can include that candidate's rule id, stored evidence, and recommendations. A dangling candidate id is marked missing rather than filled in. Library threats are labeled with their library id. A manually recorded threat is marked as recorded manually.

An accepted risk whose review date has passed is listed as expired acceptance, matching the release gate.

Executive reports include finding lines, raise posture when open high or critical work remains, and list remediation tasks. The executive report's posture and open high/critical count treat an expired acceptance as open work, matching the release gate.

Fields that are absent are omitted. The report does not invent them.

Administration can override organization report templates.
