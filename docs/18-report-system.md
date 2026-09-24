# Report System

## Reports
Executive Report and Technical Report.

## Snapshot binding
Every generated report records:
- Model Revision
- Rule Pack Version
- Rule Versions
- Risk Model Version
- Control Pack Version
- Analysis Run

This makes historical results reproducible and explainable.

## Pipeline
Report Request → Structured Report Model → Template Engine → Markdown or HTML → optional PDF.

Markdown and HTML are stored as the report body. PDF is a render target rather than a stored format: `GET /reports/{id}/pdf` renders the stored body on demand, so a report keeps one source of truth and a PDF can be produced at any time without a second copy in the database. Both stored formats render: HTML reports are flattened to the same block structure as Markdown ones (skipping `<head>`, `<style>` and the inline SVG, and leaving an explicit note that the diagram lives in the HTML report).

## PDF rendering
`engines/pdf` lays text out with the built-in Helvetica/Helvetica-Bold fonts and the standard AFM advance widths, so it needs no font files and no text-shaping dependency. It supports the subset the built-in templates emit — level 1–3 headings, `-` bullets and paragraphs — with word wrapping, a hanging bullet indent, page breaks that keep a heading with its first line, and a per-page footer. A word wider than the column is broken rather than allowed to overflow, and a safety factor on the measured width keeps a metric error from pushing a line past the right margin. The architecture diagram is deliberately not embedded: the diagram SVG carries text, resolving it needs system fonts, and the slim runtime image has none, so the HTML report stays the only rendering that inlines the DFD. Canonical-model export to PDF is a separate, still-deferred path (see Import/Export); this PDF is the report.

## Templates
Built-in templates ship in `templates/report-*.md|html`. Organizations can override any kind/format pair via `GET/PUT/DELETE /api/v1/report-templates`. Rendering stays MiniJinja and independent from domain object structs. Invalid template syntax is rejected on save.

## Outputs
Markdown and HTML are generated in-process. Technical reports carry a **Security Requirements** section listing each requirement by its `SR-###` citation, status, title, the testable statement, and the method and procedure it was verified with, so the `Threat -> Requirement -> Control -> Verification` chain is readable in the artifact a reviewer signs off. A file-based report renders the requirements the export carried; the links travel as ids and stay out of the line.
HTML includes an inline architecture SVG (same renderer as diagram download), architecture inventories (elements, flows, boundaries, assets, and data objects) and print CSS for browser print-to-PDF. Markdown keeps the text inventory only. Flow lines include classification and CIA values when those properties are set, and omit the ones that are blank. Technical reports list each finding with its severity, status, and source, including scanner imports (`source=sarif`). Executive reports list the same finding lines so leadership sees open scanner and review findings without the full technical inventory. Posture stays acceptable only when no open high risk (score at least 12) and no open or in-progress high or critical finding remains. An open high finding alone raises posture to high findings; both together say high risks and findings remain open. Resolved findings do not raise it. Both reports list each remediation task with its status, title, linked finding title when that finding still resolves, and assignee or due date when recorded. A task whose finding id does not resolve is marked missing. An empty task list stays empty; the report does not invent a task from a finding title. They list each control with status, owner, notes, catalog evidence requirements, control-linked evidence, and the latest verification result and notes when a verification row exists. They list each formal threat with its severity and status; when the threat still points at a candidate, the line also includes that candidate's rule id, stored evidence text, inventory citations, and recommendation strings. A dangling candidate id is marked missing rather than filled in. Library threats are labeled with their library id and do not receive a rule explanation. They also list each threat scenario with the parent threat title, the actor when one is recorded, and the description when it is non-blank. A scenario whose threat id does not resolve is marked missing rather than filled in. A blank actor is omitted. Risk lines include the linked scenario title when `scenario_id` is set, or `scenario missing` when that id does not resolve. Risks with no scenario omit that suffix. They also list pending threat candidates (`status=candidate`) with severity, rule id, stored evidence text, inventory citations taken from the explanation context (owning project name when recorded, plus linked data, assets, and trust boundaries), and stored recommendation strings. Blank or non-string recommendation entries are omitted. Active rule exceptions are listed with rule id, reason, and expiry when set, so a report shows why a rule was not allowed to create a candidate. Expired exceptions are omitted. External references are listed with title, URL, and related type. Model comments are listed as author, body, and related type when the comment cites a record. Fields that are absent are omitted; the report does not invent them. Accepted, rejected, and suppressed candidates are not repeated in that section. `GET /reports/{id}` returns that stored body only when the caller can read the model; Workspace can reopen it in the preview, download the body again, or download it as a PDF (`GET /reports/{id}/pdf`, `application/pdf`). Reading a report needs `model.read`, so downloading one does too.
