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
Report Request → Structured Report Model → Template Engine → Markdown or HTML. PDF renderer is reserved for a later slice; v1 ships Markdown + HTML immediately.

## Templates
Built-in templates ship in `templates/report-*.md|html`. Organizations can override any kind/format pair via `GET/PUT/DELETE /api/v1/report-templates`. Rendering stays MiniJinja and independent from domain object structs. Invalid template syntax is rejected on save.

## Outputs
Markdown and HTML are generated in-process. HTML includes an inline architecture SVG (same renderer as diagram download), architecture inventories (elements, flows, boundaries) and print CSS for browser print-to-PDF. Markdown keeps the text inventory only. Technical reports list each control with status, owner, notes, catalog evidence requirements, and control-linked evidence. Native PDF rendering remains deferred.
