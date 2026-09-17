# Canvas Pane Context Menu Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Right-click empty architecture-canvas pane to add kit stamps/zones at the cursor and run Delete / Arrange / Next STRIDE.

**Architecture:** Radix Context Menu wraps the React Flow pane. `onPaneContextMenu` stores a snapped flow point; menu items call extended `addNode` / `addBoundary` with optional `at` position (palette keeps auto-place). Arrange stays available when locked; Add/Delete stay blocked.

**Tech Stack:** React 19, TypeScript, `@xyflow/react` v12, `@radix-ui/react-context-menu`, existing `.menu` CSS, Vitest.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-09-17-canvas-context-menu-design.md`
- Pane only — do not wire `onNodeContextMenu` / `onEdgeContextMenu`
- Placement: `snapPoint(screenToFlowPosition(...))` as **top-left**; no `placeStampInZone` / `placeNestedZone` when `at` is set
- Menu lists = current `kit.stamps` + `kit.zones`
- Locked: Add + Delete disabled; Arrange + Next STRIDE enabled (drop `locked` guard on `arrangeGraph`; align palette Arrange button)
- CSS new rules under `.canvas-desk` if needed; reuse `.menu` / `.menu-item`
- TDD where logic is extractable; frequent commits
- Do not push unless asked

## File map

| File | Responsibility |
|------|----------------|
| `web/package.json` | Add `@radix-ui/react-context-menu` |
| `web/src/canvas/graph.ts` | Optional `snapFlowPoint` helper (thin wrapper / document snap) |
| `web/src/canvas/graph.test.ts` | Tests for placement helper if added |
| `web/src/canvas/ArchitectureCanvas.tsx` | Context menu UI, `at` on addNode/addBoundary, locked Arrange |
| `web/src/styles.css` | Context-menu item tweaks under `.canvas-desk` if needed |
| `web/src/styles.test.ts` | Assert scoped selectors if CSS added |
| `docs/07-frontend-design.md` | Document pane right-click |

---

### Task 1: Dependency + placement helper

**Files:**
- Modify: `web/package.json`, `web/package-lock.json` (via npm)
- Modify: `web/src/canvas/graph.ts`
- Test: `web/src/canvas/graph.test.ts`

**Interfaces:**
- Produces: `export function snapFlowPoint(x: number, y: number): { x: number; y: number }` — alias of `snapPoint` for call-site clarity (or just re-export documentation). Prefer:

```typescript
/** Snap a flow-space point for pane placement (top-left of a new stamp). */
export function snapFlowPoint(x: number, y: number): { x: number; y: number } {
  return snapPoint(x, y);
}
```

- [ ] **Step 1: Write failing test**

```typescript
it("snaps pane placement points to the 20px grid", () => {
  expect(snapFlowPoint(48, 61)).toEqual({ x: 40, y: 60 });
});
```

Import `snapFlowPoint` from `./graph`.

- [ ] **Step 2: Run test — expect FAIL**

`cd web; npx vitest run src/canvas/graph.test.ts -t "snaps pane placement"`

- [ ] **Step 3: Implement `snapFlowPoint` + install package**

```bash
cd web
npm install @radix-ui/react-context-menu@^2.2.7
```

Add `snapFlowPoint` next to `snapPoint` in `graph.ts`.

- [ ] **Step 4: Run test — expect PASS**

`cd web; npx vitest run src/canvas/graph.test.ts -t "snaps pane placement"`

- [ ] **Step 5: Commit**

```bash
git add web/package.json web/package-lock.json web/src/canvas/graph.ts web/src/canvas/graph.test.ts
git commit -m "Add snapFlowPoint helper and Radix context-menu dependency."
```

---

### Task 2: `addNode` / `addBoundary` accept `at` + unlock Arrange

**Files:**
- Modify: `web/src/canvas/ArchitectureCanvas.tsx`
- Test: `web/src/canvas/graph.test.ts` (pure position decision) **or** extract tiny helpers tested there

**Interfaces:**
- Produces:

```typescript
function resolveStampPosition(
  at: { x: number; y: number } | undefined,
  auto: { x: number; y: number },
): { x: number; y: number } {
  return at ? snapFlowPoint(at.x, at.y) : auto;
}
```

Put `resolveStampPosition` in `graph.ts` so it is unit-tested without mounting React.

- [ ] **Step 1: Failing tests**

```typescript
it("uses an explicit pane point for stamp placement instead of auto layout", () => {
  expect(resolveStampPosition({ x: 48, y: 61 }, { x: 0, y: 0 })).toEqual({ x: 40, y: 60 });
  expect(resolveStampPosition(undefined, { x: 100, y: 120 })).toEqual({ x: 100, y: 120 });
});
```

- [ ] **Step 2: Run — FAIL**

- [ ] **Step 3: Implement helper + wire canvas**

In `graph.ts` add `resolveStampPosition`.

In `ArchitectureCanvas.tsx`:

```typescript
const addNode = (type: string, label: string, at?: { x: number; y: number }) => {
  if (locked) return;
  // ...
  const auto = placeStampInZone(zones, preferred, ELEMENT_SIZE, occupied);
  const position = resolveStampPosition(at, auto);
  // ... create node at position ...
  setNodes(next);
  setSelected({ kind: "element", id });
  // ... existing persist ...
};

const addBoundary = (zone: ZoneStamp, at?: { x: number; y: number }) => {
  if (locked) return;
  const parents = ...;
  const auto = placeNestedZone(parents, { width: zone.width, height: zone.height }, parents);
  const position = resolveStampPosition(at, auto);
  // ... create boundary, setSelected({ kind: "boundary", id }), persist ...
};
```

**Arrange when locked:**

```typescript
const arrangeGraph = useCallback(() => {
  const current = archRef.current;
  if (!current) return; // remove `locked ||`
  // ... unchanged body ...
}, [fitView, getEdges, getNodes, persist, setNodes]); // drop locked from deps
```

Palette Arrange button: remove `disabled={locked}` (or `disabled={false}`).

Confirm `walkStride` has no `locked` guard (already true). Keydown Shift+A already calls `arrangeGraph` — once guard removed, keyboard matches.

- [ ] **Step 4: Tests PASS + typecheck**

```bash
cd web
npx vitest run src/canvas/graph.test.ts -t "uses an explicit pane point"
npx tsc -p tsconfig.app.json --noEmit
```

- [ ] **Step 5: Commit**

```bash
git add web/src/canvas/graph.ts web/src/canvas/graph.test.ts web/src/canvas/ArchitectureCanvas.tsx
git commit -m "Place stamps at an optional pane point and allow Arrange while locked."
```

---

### Task 3: Pane context menu UI

**Files:**
- Modify: `web/src/canvas/ArchitectureCanvas.tsx`
- Modify: `web/src/styles.css` (if needed)
- Modify: `web/src/styles.test.ts` (if CSS added)
- Modify: `docs/07-frontend-design.md`

**Interfaces:**
- Consumes: `addNode`, `addBoundary`, `removeSelection`, `arrangeGraph`, `walkStride`, `kit`, `locked`, `selected`, `snapFlowPoint`, `screenToFlowPosition` via `useReactFlow`

- [ ] **Step 1: CSS presence test (if adding scoped rules)**

If you add `.canvas-desk .canvas-context-menu` (or similar), assert in `styles.test.ts`. If reusing global `.menu` only, skip this step.

- [ ] **Step 2: Implement menu**

Import:

```typescript
import * as ContextMenu from "@radix-ui/react-context-menu";
```

Wrap `.canvas-wrap` (or the ReactFlow parent) like:

```tsx
const panePointRef = useRef<{ x: number; y: number } | null>(null);

<ContextMenu.Root>
  <ContextMenu.Trigger asChild>
    <div className="canvas-wrap" data-tool={tool}>
      <ReactFlow
        onPaneContextMenu={(event) => {
          event.preventDefault();
          const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
          panePointRef.current = snapFlowPoint(p.x, p.y);
        }}
        // ...existing props — do NOT add onNodeContextMenu
      >
        ...
      </ReactFlow>
    </div>
  </ContextMenu.Trigger>
  <ContextMenu.Portal>
    <ContextMenu.Content className="menu canvas-context-menu" /* sideOffset if needed */>
      <ContextMenu.Label className="menu-meta">Add</ContextMenu.Label>
      {kit.stamps.map((stamp) => (
        <ContextMenu.Item
          key={stamp.type}
          className="menu-item"
          disabled={locked}
          onSelect={() => {
            const at = panePointRef.current;
            if (!at) return;
            addNode(stamp.type, stamp.label, at);
          }}
        >
          <StampGlyph type={stamp.type} /> {stamp.label}
        </ContextMenu.Item>
      ))}
      {kit.zones.map((zone) => (
        <ContextMenu.Item
          key={zone.label}
          className="menu-item"
          disabled={locked}
          onSelect={() => {
            const at = panePointRef.current;
            if (!at) return;
            addBoundary(zone, at);
          }}
        >
          <ZoneGlyph /> {zone.label}
        </ContextMenu.Item>
      ))}
      <ContextMenu.Separator className="menu-sep" />
      <ContextMenu.Label className="menu-meta">Actions</ContextMenu.Label>
      <ContextMenu.Item
        className="menu-item"
        disabled={locked || !selected}
        onSelect={() => removeSelection()}
      >
        Delete selection
      </ContextMenu.Item>
      <ContextMenu.Item className="menu-item" onSelect={() => arrangeGraph()}>
        Arrange
      </ContextMenu.Item>
      <ContextMenu.Item className="menu-item" onSelect={() => walkStride()}>
        Next STRIDE
      </ContextMenu.Item>
    </ContextMenu.Content>
  </ContextMenu.Portal>
</ContextMenu.Root>
```

**Notes for implementer:**

1. Radix Context Menu Trigger captures right-click; still call `preventDefault` in `onPaneContextMenu` and set `panePointRef` from flow coords (Trigger alone may not give flow space).
2. If Trigger wraps only the pane and conflicts with node dragging, prefer: no Trigger wrapper; controlled `ContextMenu.Root` with `onOpenChange` + position via Radix docs pattern for virtual anchor — **simplest working approach**: keep Trigger asChild on `canvas-wrap`, and set `panePointRef` in `onPaneContextMenu` (fires for empty pane in RF).
3. Verify right-click on a node does **not** open the menu (RF consumes node context menu). If the Trigger still opens on nodes, switch to controlled open only from `onPaneContextMenu`.
4. Add minimal CSS if Separator needs `.canvas-desk .menu-sep { height:1px; background: ... }`.
5. After `addNode`/`addBoundary` with `at`, call `setSelected` for the new id.

- [ ] **Step 3: Docs**

In `docs/07-frontend-design.md` Canvas section add:

> Right-click empty sheet opens a context menu: add current-kit stamps or zones at the snapped cursor (top-left), or Delete selection / Arrange / Next STRIDE. Add and Delete are disabled while locked; Arrange and Next STRIDE remain available.

- [ ] **Step 4: Verify**

```bash
cd web
npx vitest run src/canvas/graph.test.ts src/styles.test.ts
npx tsc -p tsconfig.app.json --noEmit
```

Manual: right-click empty → add process under cursor; right-click node → no pane menu; locked → Add disabled, Arrange works.

- [ ] **Step 5: Commit**

```bash
git add web/src/canvas/ArchitectureCanvas.tsx web/src/styles.css web/src/styles.test.ts docs/07-frontend-design.md
git commit -m "Add pane context menu to place stamps at the cursor."
```

---

## Spec coverage

| Requirement | Task |
|-------------|------|
| Radix context menu dependency | 1 |
| snap / top-left placement | 1–2 |
| `at` on addNode/addBoundary; palette unchanged | 2 |
| Arrange when locked | 2 |
| Pane-only menu; stamps/zones/actions | 3 |
| Docs | 3 |

## Self-review

- No TBD placeholders.
- `resolveStampPosition` / `snapFlowPoint` names consistent across tasks.
- Controlled-menu fallback documented if Trigger opens on nodes.
