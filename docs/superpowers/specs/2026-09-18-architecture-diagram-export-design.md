# Design: Architecture diagram export (SVG/PNG) and HTML report embed

**Date:** 2026-09-18  
**Status:** Approved  
**Surface:** `engines/diagram.rs`, report HTML templates, `GET /threat-models/{id}/diagram`, workspace Command Palette

## Goal

Export a faithful DFD of the canonical Architecture as SVG and PNG, generated on the server from `CanonicalModel`. HTML technical and executive reports inline the same SVG. Markdown reports stay text inventories. Canvas remains a projection; the diagram is not a screenshot and is not stored as a blob.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| Source | Server-side from current tenant-scoped `CanonicalModel` |
| Visual | Faithful DFD stamp shapes, waypoint cubics, line/box boundaries; no editor chrome |
| Overlays | Architecture only — no threat/risk/issue/STRIDE marks |
| Reports | HTML inlines SVG; Markdown unchanged |
| PNG | Rasterize the same SVG with `resvg` (2×, long edge cap 4096) |
| Persistence | On-demand; already-generated report bodies keep the SVG they were rendered with |

## Non-goals

- Native PDF renderer
- CLI `export --format svg` (same function can be wired later)
- Selection-only export
- Capturing the live XYFlow pane
- Threat/risk/issue overlay on the diagram
- MiniJinja SVG templates or org-overridable diagram chrome
- Storing diagram bytes on Architecture or Evidence

## Architecture

```text
canonical_for_model (existing, tenant-scoped)
        │
        ▼
engines/diagram.rs
  render_svg(model) → String
  render_png(svg)  → Vec<u8>
        │
        ├── GET /api/v1/threat-models/{id}/diagram?format=svg|png
        └── generate_report (HTML only)
              architecture.diagram = svg
```

- Permission: same as YAML export — `get_model` / `ModelRead`. Locked models still download.
- `/export` stays YAML/JSON. Diagram is a separate resource.
- No migration. No canvas/OpenAPI domain model change beyond the new GET.

## Components

| Unit | Role |
|------|------|
| `src/engines/diagram.rs` | Pure renderer. XML-escapes all user text. |
| `GET /threat-models/{id}/diagram` | `format=svg` (default) or `png`. `Content-Disposition: attachment`. |
| `engines/report.rs` + HTML templates | Inject `architecture.diagram` with `\| safe` after the engine escaped SVG text. |
| Command Palette | Download diagram SVG / PNG. Workspace **Export** stays YAML. |
| Canvas pane menu | **Export SVG** (same download API; available while locked). |

## Drawing

**Viewport.** Union of element, boundary, and flow-waypoint boxes + 48px pad. Missing position → `(0,0)`. Missing size → DFD `180×72`, text `220×100`, box zone `480×280`, line zone `520×120`. Empty model: `480×200` SVG with mute `No architecture to draw.` Dangling flows (missing endpoint) omitted.

**Layers.** Box boundaries → line boundaries → flows → elements/text. Background `#eef1f4`. Tokens: ink `#141c2b`, mute `#4e5a68`, rule `#aeb8c4`, oxide `#6f2a1f`, patina `#1d585c`.

**Stamps (no selection, handles, STRIDE strip, badges).**

- External entity: square dashed rect
- Process: capsule (`rx = height/2`)
- Application / Service / Microservice: rounded rect `rx=6`
- API endpoint: square rect + 4px oxide bar on the left
- Data store: top and bottom strokes only
- Queue: dotted rounded rect (`rx=40% width`, `ry=18% height`), fill `#f4f7f8`
- Text: no box; 2px patina bar on the left; name wraps; no type label
- Name in ink; type label mute (`underscores → spaces`)

**Flows.** `source_handle` / `target_handle` as side+offset; missing handles face each other from rect centers. Waypoints are sheet coordinates. Path uses the canvas Catmull-Rom → cubic (`C` with control points `(p2-p0)/6`). Arrow marker. Protocol label at path midpoint. Crossing (`properties.crosses_trust_boundary`): oxide dashed `6 4`; else ink solid.

**Boundaries.** Box: no fill, dashed `rule` stroke, label on the top edge. Line: unit `points` mapped into the box, same cubic, dashed; label omitted unless `show_label` is true.

**PNG.** Scale 2× from SVG size; longest edge ≤ 4096; sheet background.

## Data flow

1. Handler loads `CanonicalModel` via `canonical_for_model`.
2. `render_svg` walks geometry and emits one `<svg xmlns="http://www.w3.org/2000/svg">`.
3. SVG download returns that string. PNG download runs `render_png`. HTML report generation calls `render_svg` once and passes it as `architecture.diagram`. Markdown renderers do not call the diagram engine.

## Error handling

- Unknown `format`: `400` validation `unsupported diagram format`.
- Missing model / no tenant access: existing `404` from `get_model`.
- Unauthenticated: existing `401`.
- Empty architecture: `200` with the empty-state SVG (not an error).
- `resvg` failure: `500` internal.
- User text in SVG is XML-escaped (`& < > " '`). Do not mark unescaped names as safe.

## Testing

Unit (`diagram.rs`):

- Empty model contains `No architecture to draw.`
- Process path/rect is a capsule; store is not a closed rect; text has no type label
- Names containing `<` are escaped
- Flow between two elements includes a path and protocol text
- Dangling flow omitted
- Crossing flow has `stroke-dasharray`
- Three-point chain (source, waypoint, target) emits `C`
- Line boundary emits a dashed path
- Missing size uses `180`×`72`
- `render_png` bytes start with PNG magic `\x89PNG`

API:

- `GET .../diagram` is `image/svg+xml` and includes a placed process
- `?format=png` is `image/png` and PNG magic
- `?format=gif` is 400
- HTML technical and executive report bodies contain `<svg`; Markdown technical does not

Frontend:

- Command palette lists Download diagram SVG and PNG
- Pane context menu lists Export SVG after Next STRIDE and does not disable it while locked
- `downloadBlob` triggers an object URL click (extend `copy.test.ts`)

## Keyboard / UI copy

| Action | Where |
|--------|--------|
| Export architecture as YAML | Existing Export button + palette |
| Download diagram SVG | Command Palette |
| Export SVG | Canvas pane context menu |
| Download diagram PNG | Command Palette |
