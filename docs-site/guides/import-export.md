# Import and export

External inputs never write the live architecture directly. They become an **import draft**, a person reviews the diff, and only then can the draft be committed.

<figure class="tf-figure" markdown="span">
  ![Import draft review path](../assets/diagrams/import-review.svg){ width="100%" style="width:100%;height:auto;" }
  <figcaption>Canonical files, code drafts, Threat Dragon JSON, and SBOM JSON all stage through import-draft review before commit.</figcaption>
</figure>

## Canonical formats

JSON and YAML are the canonical bidirectional threat model formats.

## Import pipeline

File or text → format detection → parser → normalized intermediate model → validation → import draft → user review → commit.

```mermaid
flowchart LR
  In[File / text] --> Det[Format detection]
  Det --> Par[Parser]
  Par --> Norm[Normalized model]
  Norm --> Val[Validation]
  Val --> Draft[Import draft]
  Draft --> Rev{Human review}
  Rev -->|Commit| Live[Live architecture]
  Rev -->|Discard| X[Draft removed]
```

Parsers never directly mutate the formal model. HTTP import stores one pending draft per organization and model. The live architecture is unchanged until the draft is committed.

A model with no pending import returns an empty draft rather than an error. Discarding a draft removes it. Re-import replaces the pending draft. A locked architecture rejects a new draft. Drafts with validation errors stay reviewable but cannot commit.

CLI `import` parses and validates a file. It does not write a stored threat model.

## Wrappers and other inputs

Markdown import takes the first `yaml`, `yml`, or `json` fenced block, or an unlabeled fence. HTML import takes the first `<pre>` or `<code>` block.

PDF import returns a deferred error.

## Code-to-threat-model drafts

OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML can produce a canonical architecture draft: elements, flows, and boundaries, plus structured issues. The draft still goes through import review before it is committed. After commit, Analyze can be run. Nothing becomes a threat without review.

## Threat Dragon and SBOM

| Format | What is imported | After commit |
| --- | --- | --- |
| OWASP Threat Dragon JSON | Diagram cells map to elements, flows, and boundaries. Threats already in the file become reviewable candidates (`generated_by=threat_dragon_import`). | Candidates still need human acceptance. They are never auto-accepted threats, and the importer does not invent evidence. |
| CycloneDX JSON SBOM | Components become assets and light architecture elements for application/container components. | Same import-draft review path. |
| SPDX JSON SBOM | Same draft path as CycloneDX JSON. | SPDX XML/tag-value remains reserved. |

!!! important
    Threat Dragon threats enter the product as **candidates for review**. They do not become formal threats and do not invent evidence.

## Reuse

A template or an exported model can be applied to more than one threat model. An id that is free is kept. An id that already belongs to another model is replaced with a new one derived from the target model and the original id, so importing the same file into the same model again keeps those ids. Flow endpoints, boundary members and parents, and imported element references follow the replacement.

Applying a template does not rename the target model.

## Export

Export formats are JSON, YAML, Markdown, HTML, and SVG/PNG diagrams. Markdown and HTML wrap canonical YAML so the same file can be imported again.

When the model has security records, export adds a `security` block. File evidence stays in local storage and is not copied into the file.

Canonical-model export to PDF is not a supported target. Report PDFs are supported separately. See [Reports](reports.md).

## SARIF

`POST /api/v1/threat-models/{id}/findings/import` accepts SARIF 2.1 JSON and creates findings and evidence. It does not assert a threat, does not fetch URLs, and skips duplicate fingerprints.

Findings can also be exported as a SARIF 2.1.0 log.

## Diagrams

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a DFD from the current canonical architecture. It is not a canvas screenshot, and it does not overlay threats or risks.
