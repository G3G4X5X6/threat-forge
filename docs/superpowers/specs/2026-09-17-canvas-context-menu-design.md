# Design: Canvas pane context menu

**Date:** 2026-09-17  
**Status:** Approved for planning  
**Surface:** Architecture canvas (`web/src/canvas`)

## Goal

Right-click empty canvas (pane) to open a context menu that places kit stamps / trust zones at the click position, plus common sheet actions.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| Menu contents | Full menu: stamps, zones, and common actions (option C) |
| Where it opens | Pane only — not on nodes/edges (option A) |
| When locked | Menu still opens; **Add** and **Delete** disabled. **Arrange** and **Next STRIDE** remain enabled (treat as view/navigation). Keyboard Shift+A / Shift+W should match — drop the `locked` early-return for those two actions only. |
| Implementation | Radix Context Menu + explicit flow coordinates |
| Placement anchor | Snapped flow point is the **top-left** of the new element or boundary |

## Non-goals

- Context menus on nodes, edges, or selection chrome (can be a follow-up)
- Changing left palette stamp behavior
- Drag-from-menu or multi-place
- Custom context menu without Radix (unless Context Menu package proves blocked)

## Interaction

1. User right-clicks empty pane → browser menu suppressed (`preventDefault`).
2. Menu opens at pointer (Radix Context Menu).
3. Choosing a stamp / zone creates the node at `snapPoint(screenToFlowPosition(clientXY))` as top-left, then persists like palette add.
4. Escape / click outside closes without placing.
5. Right-click on a node or edge does **not** open this menu (XYFlow default / no pane handler).

### Menu structure

```
Add
  ├─ [kit stamp…]     (StampGlyph + label; disabled if locked)
  └─ [zone stamp…]    (ZoneGlyph + label; disabled if locked)
────────
Actions
  ├─ Delete selection (disabled if locked or nothing selected)
  ├─ Arrange          (Shift+A; enabled when locked — view layout)
  └─ Next STRIDE      (Shift+W; enabled when locked — focus navigation)
```

Stamp / zone lists mirror the current kit (`kit.stamps`, `kit.zones`) so the menu stays aligned with the left palette.

**Locked:** Add and Delete stay blocked. Arrange / Next STRIDE run even when locked (update `arrangeGraph` / `walkStride` / keydown to allow them).

## Placement

- Convert pointer → flow with `screenToFlowPosition`, then `snapPoint` / `GRID_SIZE` (20).
- Elements: `position = snapped`, size `ELEMENT_SIZE` (or zone width/height for boundaries).
- Do **not** call `placeStampInZone` / `placeNestedZone` for context-menu placement; the click is the placement.
- Membership still derives from geometry after persist (existing `architectureFromGraph` path).
- After place: select the new node and open inspector selection as today when selecting a stamp from the palette is not required — prefer selecting the new element so the user can rename immediately.

## Components

### Dependency

- Add `@radix-ui/react-context-menu` to `web/package.json` (peer pattern same as Dropdown Menu).

### `ArchitectureCanvas.tsx`

- Wire `onPaneContextMenu`.
- Store last pane flow point in a ref for the menu item handlers (or close over coordinates from the open event).
- Extend `addNode` / `addBoundary` with optional `at?: { x: number; y: number }` — when provided, use that position; when omitted, keep current auto-place helpers for palette buttons.
- Render Context Menu content beside React Flow (portal), styled with existing `.menu` classes under `.canvas-desk` if scoping is required.

### Styles

- Reuse `.menu` / menu item look from Shell / Workspace.
- If Context Menu needs extra selectors, scope under `.canvas-desk` (frontend style-scope rule).

### Docs

- Update `docs/07-frontend-design.md`: pane right-click menu for add-at-cursor and sheet actions; locked disables add/delete.

## Testing

| Case | Expect |
|------|--------|
| `addNode(..., at)` | Uses snapped `at` as position; does not call zone auto-place |
| `addBoundary(..., at)` | Uses snapped `at` as position |
| Locked | Add/Delete paths no-op / disabled |
| Unit | Pure position helper if extracted (`snapPanePoint(client, screenToFlow)`) |

No E2E required for v1; manual check: right-click empty sheet → add process at cursor; right-click node → no this menu.

## Risks

| Risk | Mitigation |
|------|------------|
| Pane vs node hit-testing | Only `onPaneContextMenu` — not `onNodeContextMenu` |
| Persist / selection races | Reuse existing `addNode` persist path |
| Menu lists diverge from palette | Single source: `kit.stamps` / `kit.zones` |

## Acceptance

1. Right-click empty canvas opens the menu; stamps/zones match current kit.
2. Choosing a stamp places it at the snapped click (top-left).
3. Choosing a zone places that trust boundary at the snapped click.
4. Delete / Arrange / Next STRIDE work as labeled; Delete disabled with empty selection.
5. Locked model: Add and Delete disabled; Arrange and Next STRIDE still runnable.
6. Right-click on a component or flow does not open this pane menu.
