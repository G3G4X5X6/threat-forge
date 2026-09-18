# Architecture Diagram Export Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Server-render a faithful DFD SVG/PNG from `CanonicalModel` and inline that SVG in HTML reports.

**Architecture:** Pure `engines/diagram.rs` walks canonical geometry. `GET /threat-models/{id}/diagram` downloads SVG or PNG. HTML report templates receive `architecture.diagram`. Canvas is not involved.

**Tech Stack:** Rust, resvg/tiny-skia, MiniJinja, Axum, React Command Palette.

## Global Constraints

- Canvas is a projection; diagram source is `CanonicalModel` only.
- No threat/risk/issue/STRIDE marks on the diagram.
- HTML reports inline SVG; Markdown reports stay text.
- No new Sheet-bar buttons; Command Palette only for diagram download.
- Export button remains YAML.
- No migrations. XML-escape all user text in SVG.
- Tokens: ink `#141c2b`, mute `#4e5a68`, rule `#aeb8c4`, oxide `#6f2a1f`, patina `#1d585c`, sheet `#eef1f4`.
- Default sizes: DFD 180×72, text 220×100, box zone 480×280, line zone 520×120.
- PNG 2×, longest edge ≤ 4096.

---

### Task 1: Diagram engine SVG + PNG

**Files:**
- Create: `src/engines/diagram.rs`
- Modify: `src/engines/mod.rs` (add `pub mod diagram;`)
- Modify: `Cargo.toml` (add `resvg`)

**Produces:**
- `pub fn render_svg(model: &CanonicalModel) -> String`
- `pub fn render_png(svg: &str) -> AppResult<Vec<u8>>`
- `pub fn filename(model_name: &str, ext: &str) -> String`

- [ ] **Step 1: Write failing unit tests** in `src/engines/diagram.rs` covering empty model, stamp shapes, XML escape, dangling flow, crossing dash, cubic waypoint, line boundary, default size, PNG magic.
- [ ] **Step 2: Run tests — they fail** because `diagram` is missing.
- [ ] **Step 3: Implement `render_svg` / `render_png`** with the drawing rules in the spec. Add `resvg`.
- [ ] **Step 4: Run `cargo test --lib engines::diagram` — pass.**

### Task 2: API + HTML reports

**Files:**
- Modify: `src/application/mod.rs` (`export_diagram`)
- Modify: `src/api.rs` (route, utoipa path)
- Modify: `src/engines/report.rs` (pass `architecture.diagram` for HTML)
- Modify: `templates/report-technical.html`, `templates/report-executive.html`
- Modify: `tests/v1.rs`

**Produces:**
- `GET /api/v1/threat-models/{id}/diagram?format=svg|png`
- HTML reports contain `<svg`; Markdown does not

- [ ] **Step 1: Write API/report tests** (SVG content-type, PNG magic, bad format 400, HTML has svg, Markdown does not).
- [ ] **Step 2: Run — fail.**
- [ ] **Step 3: Wire handler, report context, templates.**
- [ ] **Step 4: Tests pass.**

### Task 3: Frontend download

**Files:**
- Modify: `web/src/lib/copy.ts` (`downloadBlob`)
- Modify: `web/src/lib/copy.test.ts`
- Modify: `web/src/api.ts` (`downloadDiagram`)
- Modify: `web/src/pages/WorkspacePage.tsx` (palette commands)

- [ ] **Step 1: Test `downloadBlob`.**
- [ ] **Step 2: Implement client + palette commands.**
- [ ] **Step 3: `npm test` for touched files.**

### Task 4: Docs

**Files:**
- Modify: `docs/07-frontend-design.md`, `docs/15-import-export.md`, `docs/18-report-system.md`, `docs/16-api-specification.md`

- [ ] **Step 1: Document endpoint, palette actions, HTML embed, Markdown unchanged.**
