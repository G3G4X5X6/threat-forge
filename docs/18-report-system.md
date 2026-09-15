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
Report Request → Job → Structured Report Model → Template Engine → HTML → PDF renderer where needed.

## Templates
Templates are versioned and customizable at organization level. Keep rendering independent from domain objects.

## Outputs
PDF, HTML, Markdown. Architecture diagrams can be SVG/PNG.
