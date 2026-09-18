# Import / Export

## Canonical
JSON/YAML are the canonical bidirectional Threat Model formats.

## Import pipeline
File/Text/URL → Format Detection → Parser → Normalized Intermediate Model → Validation → Import Draft → User Review → Commit.

Parsers never directly mutate the formal model.

## Formats
v1: canonical JSON/YAML; Markdown/HTML/PDF import through draft parsers where practical; adapters are extensible for external tools.

## Security formats
Generic security finding import, SARIF support and SBOM boundary/reserved adapters. Imported scanner data becomes Evidence/Finding/Component context and does not automatically assert a Threat without analysis/review.

## Export
JSON, YAML, Markdown, HTML, SVG/PNG diagram. Native PDF remains deferred.

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a faithful DFD from the current canonical Architecture (no canvas screenshot, no threat/risk overlays). HTML reports inline the same SVG; Markdown reports keep the text inventory.

## External adapters
Adapter interface reserved for Threat Dragon, Microsoft Threat Modeling Tool, IriusRisk and custom enterprise formats; implement only validated formats.
