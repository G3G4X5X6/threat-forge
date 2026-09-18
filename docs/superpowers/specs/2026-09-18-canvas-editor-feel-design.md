# Design: Canvas editor feel (undo, drag-drop, copy/paste)

**Date:** 2026-09-18  
**Status:** Approved for planning  
**Surface:** Architecture canvas (`web/src/canvas`)

## Goal

Give the Architecture Canvas session-local undo/redo, drag-from-palette placement, and same-sheet copy/paste of the current selection. The canvas stays a projection of canonical Architecture. No Analyze, rule-pack, or API contract changes.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| Focus | Editor feel: undo/redo, palette drag-drop, copy/paste |
| Undo model | In-memory Architecture snapshot stack for this open canvas session |
| Copy/paste | Same-sheet clone of the selection; new IDs; +20px offset; connecting flows come along |
| Implementation | Snapshot stack hooked into `persist`; HTML5 drag reuses `addNode` / `addBoundary` |

## Non-goals

- Analyze, rule packs, OpenAPI, or Revisions Restore as the undo mechanism
- `navigator.clipboard` / cross-model paste
- Surviving refresh or switching threat models
- Undo of Threat / Risk / Control / comment edits
- New Sheet-bar buttons (keyboard + command palette only)
- Command objects or React Flow built-in history

## Data model

History and clipboard are **frontend session state**. They are not stored on Architecture, revisions, or localStorage.

### History

```ts
type HistoryStacks = {
  undo: Architecture[];
  redo: Architecture[];
};
```

- Each entry is a JSON deep copy of the canonical `Architecture` (`elements`, `flows`, `boundaries`, `memberships`).
- Cap: 50 undo frames. Pushing past the cap drops the oldest.
- Identical consecutive frames (stable JSON) are not pushed.
- Switching `modelId` or unmounting the canvas clears both stacks.
- An `applyingHistory` flag prevents a history apply from pushing itself.

### Clipboard fragment

```ts
type CanvasFragment = {
  elements: Architecture["elements"];
  flows: Architecture["flows"];
  boundaries: Architecture["boundaries"];
  memberships: Architecture["memberships"];
};
```

Held in a module/ref for the current model session. Cleared when `modelId` changes.

## Interaction

### Undo / redo

- Before every `persist` `save.mutate`, push `archRef.current` onto undo and clear redo (unless `applyingHistory`, or the built next Architecture equals current).
- Gestures already persist on pointer-up (node drag, boundary drag, endpoint, waypoint), so one gesture is one undo step.
- Inspector architecture edits that call `persist` are undoable the same way.
- `Mod+Z` undoes; `Mod+Y` or `Mod+Shift+Z` redoes (`Mod` = Ctrl on Windows/Linux, Meta on macOS).
- Apply: set `applyingHistory`, write the snapshot into the React Query architecture cache and `archRef`, project with existing `toNodes` / `toEdges`, `save.mutate` that snapshot, then clear the flag.
- Empty stack: silent no-op.
- Locked model: Z/Y do nothing.
- If `save.isPending`, ignore Z/Y until it settles (avoid two in-flight architecture writes).
- Failed save: existing toast only; do not extra-rollback (same as a failed drag persist).

### Palette drag-drop

- Unlocked stamp and zone buttons use a pointer place-drag (not HTML5 `draggable`) so the sheet's box-select / auto-pan cannot steal the gesture and freeze the page.
- Movement within `STAMP_PLACE_SLOP` stays a click-to-stamp. Past the slop, releasing over `.canvas-wrap` places at `screenToFlowPosition` → existing `resolveStampPosition` / snap → `addNode` or `addBoundary` with that point as top-left.
- Native `dragstart` is cancelled. While placing, `selectionOnDrag` and `nodesDraggable` stay off.
- After a place-drag, the click that follows `pointerup` (including after a microtask checkpoint) is ignored so a second stamp is not auto-placed elsewhere. A later palette click still stamps.
- Click-to-stamp on the palette and right-click pane menu stay unchanged.
- Dropping on a node still places at that flow coordinate (not a no-op).
- Connect / Pan: drop still places; it does not start a flow.
- Locked: pointer place-drag is ignored.

### Copy / paste

- `Mod+C` copies the current selection into the in-memory fragment. Bare `C` remains Connect; bare `V` remains Select. Only `Mod+C` / `Mod+V` are clipboard.
- Copy set:
  - Selected elements and selected boundaries.
  - Flows whose **both** endpoints are in the copied element set.
  - If the selection includes a flow whose endpoints are not both selected, also include those two endpoint elements, then include that flow.
  - Memberships whose element id and boundary id are both in the copied sets.
- `Mod+V` clones the fragment: every id is new (`crypto.randomUUID()` / existing `flow-` prefix for flows). Positions, line-boundary points, and flow waypoints shift by `GRID_SIZE` (20) on both x and y. Handles stay as stored side+offset (they are relative to the stamp). `properties_json` copies through.
- After paste: persist, select all cloned subjects (multi-selection).
- Repeated paste keeps offsetting from the last paste origin (each paste +20,+20 from the fragment currently on the clipboard, and the clipboard positions advance so the next paste shifts again).
- Empty clipboard: toast `Nothing to paste.`
- Locked: copy allowed (read-only); paste disabled.
- Focus in `input, textarea, select, [contenteditable]`: do not handle C/V/Z/Y.

### Command palette

Add **Undo**, **Redo**, and **Paste** (enabled with the same rules as the keys). Do not add Copy (selection-only, no extra UI needed).

## Components

| File | Role |
|------|------|
| `web/src/canvas/history.ts` | Pure stack: `createHistory`, `push`, `undo`, `redo`, `clear`, `canUndo`, `canRedo` |
| `web/src/canvas/clipboard.ts` | `fragmentFromSelection`, `cloneFragment` (id remap + offset) |
| `web/src/canvas/hotkeys.ts` | Classify a `KeyboardEvent`: ignore-in-field, undo, redo, copy, paste, or existing tool keys |
| `web/src/canvas/stamp-place.ts` | Click slop vs place-drag; hit-test `.canvas-wrap` |
| `web/src/canvas/ArchitectureCanvas.tsx` | Wire persist, keys, pointer place-drag, command palette |
| `web/src/canvas/history.test.ts` | Stack behaviour |
| `web/src/canvas/clipboard.test.ts` | Fragment + clone |
| `web/src/canvas/hotkeys.test.ts` | `Mod+C` ≠ Connect; bare `C` = Connect |
| `web/src/canvas/stamp-place.test.ts` | Slop keeps click-to-stamp; past slop is not HTML5 drag |
| `docs/07-frontend-design.md` | Document shortcuts and drag-drop |

Do not change backend handlers, migrations, or OpenAPI.

## Error handling

- Save errors: existing `toast(err.message)`.
- Paste with nothing copied: `Nothing to paste.`
- Undo/redo with empty stack: silent.
- History apply while a save is in flight: ignore the key until pending clears.
- Malformed fragment (missing endpoint after remap): drop that flow; do not paste a dangling edge.

## Testing

Unit (Vitest):

- History: push → undo restores previous and enables redo; redo restores next; identical frame skipped; 51st push drops oldest; clear empties both.
- Clipboard: two selected elements include the flow between them; selecting only a flow includes both endpoints; membership remaps to new boundary+element ids; clone offsets by 20 and all ids change; waypoints and line-boundary points offset; handles unchanged.
- Hotkeys: `Ctrl+C` / `Meta+C` → copy; `c` without mod → connect; `v` without mod → select; `Ctrl+V` → paste; ignored inside textarea.

Browser (after implement):

1. Drag a Process stamp onto empty sheet; it lands on the grid and persists.
2. `Ctrl+Z` removes that stamp; `Ctrl+Y` brings it back.
3. Select two connected components, `Ctrl+C` `Ctrl+V`: clones appear offset with the flow between them, new ids, original untouched.
4. Locked model: drag, paste, and Z/Y do not mutate.

## Keyboard map (delta)

| Key | Action |
|-----|--------|
| `C` | Connect tool (unchanged) |
| `V` | Select tool (unchanged) |
| `Mod+C` | Copy selection |
| `Mod+V` | Paste clone |
| `Mod+Z` | Undo last architecture persist |
| `Mod+Y` / `Mod+Shift+Z` | Redo |
