# Import / Export

## Canonical
JSON/YAML are the canonical bidirectional Threat Model formats.

## Import pipeline
File/Text → Format Detection → Parser → Normalized Intermediate Model → Validation → Import Draft → User Review → Commit.

Parsers never directly mutate the formal model. HTTP `POST /api/v1/threat-models/{id}/import` stores one pending draft per organization+model (`import_drafts`). The live architecture is unchanged until `POST /import-draft/commit`. `GET /import-draft` returns the current draft with a live diff and `can_commit`; `DELETE /import-draft` discards it. Re-import replaces the pending draft. Locked architecture rejects a new draft. Drafts with validation errors stay reviewable but cannot commit.

Internal apply (`import_model`) is reserved for template apply and snapshot restore, which still reject invalid payloads instead of creating a draft. URL fetch is deferred (SSRF). CLI `import` parses and validates a file; it does not write a stored threat model.

## Formats
v1: canonical JSON/YAML. Markdown import takes the first `yaml`/`yml`/`json` fenced block (or an unlabeled fence). HTML import takes the first `<pre>` or `<code>` block. Both share the HTTP draft parser and CLI `import`/`analyze`/`validate`. PDF import returns an honest deferred error. External modeling-tool adapters remain reserved.

## Security formats
Generic security finding import: `POST /api/v1/threat-models/{id}/findings/import` accepts SARIF 2.1 JSON (`{content}`) and creates Finding + Evidence (`source=sarif`). It does not automatically assert a Threat, does not fetch URLs, and skips duplicate fingerprints. Unique component name/id matches are recorded on evidence. SBOM adapters remain reserved.

## Export
JSON, YAML, Markdown, HTML, SVG/PNG diagram. Native PDF remains deferred.

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a faithful DFD from the current canonical Architecture (no canvas screenshot, no threat/risk overlays). HTML reports inline the same SVG; Markdown reports keep the text inventory.

## External adapters
Adapter interface reserved for Threat Dragon, Microsoft Threat Modeling Tool, IriusRisk and custom enterprise formats; implement only validated formats.
