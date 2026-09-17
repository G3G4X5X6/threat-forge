# Design: Draggable data-flow waypoints

**Date:** 2026-09-17  
**Status:** Approved for planning  
**Surface:** Architecture canvas (`web/src/canvas`)

## Goal

Let modelers bend data-flow edges on the sheet: one midpoint control by default, more waypoints when needed, persisted with the architecture.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| Interaction model | Midpoint + optional extra waypoints (option C) |
| Add / remove | Double-click path to add; drag waypoint near an endpoint (~24px) to remove (option A) |
| Persistence | Store in flow `properties_json` (option A) |
| Path style when bent | Custom multi-segment path (straight segments with small corner radius), not third-party smart-edge |
| Default (no waypoints) | Keep current single `getBezierPath` |

## Non-goals

- Automatic node-avoiding routing / A\*
- Backend schema or OpenAPI changes
- Real-time collaborative editing of waypoints
- Editing waypoints while the model is locked

## Data model

Waypoints live beside existing handle fields on the flow:

```json
{
  "source_handle": "right",
  "target_handle": "left",
  "crosses_trust_boundary": true,
  "waypoints": [{ "x": 240, "y": 160 }, { "x": 240, "y": 280 }]
}
```

Rules:

- Coordinates are **flow/sheet absolute** positions (same space as node `position`).
- Values are snapped with existing `snapPoint` / `GRID_SIZE` (20px) on write.
- Empty array or missing key means “no waypoints” → bezier default. On persist, omit the `waypoints` key when empty (do not leave `[]` lingering after the last point is removed).
- Invalid entries are dropped by `normalizeWaypoints` (finite numbers only). `normalizeWaypoints` returns `undefined` when nothing remains after filtering.
- When nodes move, waypoints **stay absolute** (do not translate with the source/target). That keeps intentional detours stable.

Domain projection:

- `projectFlows` exposes `waypoints?: { x: number; y: number }[]`.
- `architectureFromGraph` reads `edge.data.waypoints` (fallback to previous `properties_json.waypoints`) and merges without wiping `source_handle` / `target_handle`.
- `toEdges` / `commitDraft` pass waypoints through `edge.data`.

## Interaction

### Selection

- Control points render only when the flow edge is selected (and the model is not locked).
- If selected and `waypoints` is empty, show a **ghost midpoint** on the current bezier label center (or path midpoint). Dragging the ghost commits the first real waypoint.

### Add

- Double-click the edge interaction path (not the protocol label) inserts a waypoint at the pointer (snapped), ordered along the polyline from source → existing waypoints → target.

### Drag

- Pointer down on a waypoint: `screenToFlowPosition` → snap → update that waypoint in `edge.data` via `setEdges` during move.
- Pointer up: call canvas `persist` (same timing as node drag-stop).

### Remove

- On pointer up, if the waypoint is within **24px** of the source or target handle position, remove it.
- Removing the last waypoint restores bezier rendering.

### Connect / create

- New flows start with no waypoints (bezier). Bending is a post-create edit.

## Components

### `FlowEdgeView` (`edges.tsx`)

1. Read `data.waypoints`.
2. Build SVG `path`:
   - No waypoints → `getBezierPath` (unchanged).
   - With waypoints → polyline `M`/`L` through `[source, ...waypoints, target]` (no fillets in v1).
3. Keep protocol label via `EdgeLabelRenderer` at path midpoint (average of segment midpoints is fine).
4. When `selected` and canvas is not locked, render waypoint handles in `EdgeLabelRenderer` (`nodrag` / `nopan`).
5. Wire double-click on the interaction path; drag handlers on waypoint dots.
6. **Locked / persist channel:** `CanvasInner` provides a React context `{ locked, persistView }` that `FlowEdgeView` reads. Do not put callbacks on `edge.data`. Reuse stable selection patterns (no inline `onSelectionChange`).

### Canvas wiring (`ArchitectureCanvas.tsx`)

- Pass `waypoints` in `toEdges` from projected flows.
- Ensure `persist` / `architectureFromGraph` round-trips waypoints.
- Locked models: hide handles and ignore add/drag.

### Styles (`.canvas-desk` in `styles.css`)

- Waypoint handle: small filled disc, ink border, sheet fill; ghost midpoint at reduced opacity.
- Scope all rules under `.canvas-desk` (frontend style-scope rule).

### Docs

- Update `docs/07-frontend-design.md` Canvas bullet: selected flows expose draggable waypoints; double-click to add; drag to endpoint to remove; persisted in `properties_json`.

## Testing

| Case | Expect |
|------|--------|
| `normalizeWaypoints` | Drops bad points; snaps; returns `undefined` when empty |
| `architectureFromGraph` | Writes `waypoints` into `properties_json` with handles intact |
| `projectFlows` | Reads waypoints back onto projected flow |
| Round-trip | Edge with two waypoints survives graph → domain → `toEdges` |
| Clear | Empty waypoints omit key or clear array so bezier returns |

No E2E required for v1; unit tests in `graph.test.ts` (and a thin edge-path helper test if path building is extracted).

## Risks and mitigations

| Risk | Mitigation |
|------|------------|
| Infinite update loops from edge `setState` | Stable callbacks; only mutate the edited edge’s `data` |
| Waypoints under trust-boundary shells | Boundary shells already `pointer-events: none`; waypoint UI is in label renderer with pointer events |
| Overlap with label click-to-select | Double-click / drag targets are path and waypoint dots, not the label |

## Acceptance

1. Select a flow → ghost midpoint appears; drag creates a lasting bend.
2. Double-click path → extra waypoint; drag reshapes the polyline.
3. Drag waypoint onto an endpoint → point removed; last removal restores bezier.
4. Save / reload (or invalidate architecture query) → bends remain.
5. Locked model → no waypoint editing.
6. Existing handle-side persistence and flow select/delete still work.
