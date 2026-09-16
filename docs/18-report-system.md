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
Templates are versioned and customizable at organization level. Keep rendering independent from domain objects.

## Outputs
Markdown and HTML are generated in-process from versioned templates (`templates/report-*.md|html`). HTML includes architecture inventories (elements, flows, boundaries) and print CSS for browser print-to-PDF. Native PDF rendering and organization-level custom templates remain deferred.
