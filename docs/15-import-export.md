# Import / Export

## Canonical
JSON/YAML are the canonical bidirectional Threat Model formats.

## Import pipeline
File/Text → Format Detection → Parser → Normalized Intermediate Model → Validation → Import Draft → User Review → Commit.

Parsers never directly mutate the formal model. HTTP `POST /api/v1/threat-models/{id}/import` stores one pending draft per organization+model (`import_drafts`). The live architecture is unchanged until `POST /import-draft/commit`. `GET /import-draft` returns the current draft with a live diff and `can_commit`; `DELETE /import-draft` discards it. Re-import replaces the pending draft. Locked architecture rejects a new draft. Drafts with validation errors stay reviewable but cannot commit.

Internal apply (`import_model`) is reserved for template apply and snapshot restore. Template apply still rejects invalid payloads and does not create a draft. Snapshot restore uses the same apply path: when the revision contains `security`, that block replaces the live security records. A revision without `security` leaves them in place. URL fetch is deferred (SSRF). CLI `import` parses and validates a file; it does not write a stored threat model.

## Formats
v1: canonical JSON/YAML. Markdown import takes the first `yaml`/`yml`/`json` fenced block (or an unlabeled fence). HTML import takes the first `<pre>` or `<code>` block. Both share the HTTP draft parser and CLI `import`/`analyze`/`validate`. PDF import returns an honest deferred error. External modeling-tool adapters remain reserved.

## Security formats
Generic security finding import: `POST /api/v1/threat-models/{id}/findings/import` accepts SARIF 2.1 JSON (`{content}`) and creates Finding + Evidence (`source=sarif`). It does not automatically assert a Threat, does not fetch URLs, and skips duplicate fingerprints. Unique component name/id matches are recorded on evidence. SBOM adapters remain reserved.

## Export
JSON, YAML, Markdown, HTML, SVG/PNG diagram. Markdown and HTML wrap canonical YAML so the same file can be imported again. When the model has threats, scenarios, risks, controls, findings, remediations, non-file evidence, references, threat candidates, rule exceptions, risk treatments, control verifications, or comments, export adds a `security` block with those records. File evidence stays in local storage and is not copied into the file. Removing evidence (`DELETE /evidence/{id}`) deletes its bytes and its `storage_objects` row as well, so the export never has to account for an orphan. `POST /import-draft/commit` replaces the target model's threats, scenarios, risks, and controls when `security` is present. Findings, remediations, non-file evidence, references, candidates, rule exceptions, and comments are replaced only when that key is present, so an older export does not erase them. Replacing risks and controls deletes their treatments and verifications first; those histories are written back only when the file includes them. Imported candidates are not tied to an analysis run. An id that is free is kept; an id that already belongs to another model is replaced with a new one. An accepted threat keeps `candidate_id` when that candidate is in the same file, so the recorded explanation still resolves after import. `analysis_policy` and `profile` travel with the file. Import and snapshot restore write them back when the field is present. Assets and data objects in the canonical file replace the target model's inventory, including an empty list. Snapshot restore and import also write the captured model name, description, environment, and tags. Applying a template does not rename the target model. Snapshot restore also writes `architecture_locked` when the revision includes it, and can rewrite a locked architecture when the caller holds `model.lock`. Snapshot restore writes lifecycle `status` back when the revision includes it, without walking the transition graph and without firing the publish analysis trigger. File import leaves the lock and lifecycle unchanged and still refuses to commit while the model is locked. A file without `security` leaves existing records in place. `GET /threat-models/{id}/export?format=pdf` returns a deferred error instead of another format: canonical-model export to PDF is not a supported target, because a PDF of a YAML model carries no information the file does not. This is separate from report PDFs, which are supported (`GET /reports/{id}/pdf`, see Report System).

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a faithful DFD from the current canonical Architecture (no canvas screenshot, no threat/risk overlays). HTML reports inline the same SVG; Markdown reports keep the text inventory.

## External adapters
Adapter interface reserved for Threat Dragon, Microsoft Threat Modeling Tool, IriusRisk and custom enterprise formats; implement only validated formats.
