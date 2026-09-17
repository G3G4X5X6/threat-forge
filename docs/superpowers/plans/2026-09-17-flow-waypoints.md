# Draggable Flow Waypoints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let modelers bend architecture-canvas data flows with a ghost midpoint, extra double-click waypoints, endpoint-proximity delete, and `properties_json` persistence.

**Architecture:** Pure geometry helpers in `graph.ts` normalize and order waypoints. `FlowEdgeView` draws bezier (no waypoints) or `M`/`L` polylines (with waypoints), hosts draggable handles, and commits via a small React context from `CanvasInner`. Domain round-trip mirrors `source_handle` / `target_handle`.

**Tech Stack:** React 18, TypeScript, `@xyflow/react` v12, Vitest, existing canvas projection in `web/src/canvas`.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-09-17-flow-waypoints-design.md`
- Coordinates are sheet-absolute; snap with `snapPoint` / `GRID_SIZE` (20)
- Empty waypoints omit the `properties_json.waypoints` key
- v1 path with waypoints is polyline `M`/`L` only (no fillets, no smart routing)
- No backend / OpenAPI / schema migrations
- CSS scoped under `.canvas-desk`
- TDD: failing test before production code; frequent commits
- Do not put persist callbacks on `edge.data`; use React context

## File map

| File | Responsibility |
|------|----------------|
| `web/src/canvas/graph.ts` | `FlowWaypoint`, `normalizeWaypoints`, insert/remove helpers, projection I/O |
| `web/src/canvas/graph.test.ts` | Unit tests for helpers + architecture round-trip |
| `web/src/canvas/edges.tsx` | `polylinePath`, `FlowEdgeView` UI, consume canvas context |
| `web/src/canvas/canvas-context.tsx` | `{ locked, persistView }` context (new, tiny) |
| `web/src/canvas/ArchitectureCanvas.tsx` | Provide context; pass `waypoints` in `toEdges` |
| `web/src/styles.css` | Waypoint / ghost handle styles under `.canvas-desk` |
| `web/src/styles.test.ts` | Assert CSS selectors exist |
| `docs/07-frontend-design.md` | Document waypoint UX |

---

### Task 1: Waypoint normalize + insert/remove helpers

**Files:**
- Modify: `web/src/canvas/graph.ts`
- Test: `web/src/canvas/graph.test.ts`

**Interfaces:**
- Produces:
  - `export type FlowWaypoint = { x: number; y: number }`
  - `export const WAYPOINT_REMOVE_RADIUS = 24`
  - `export function normalizeWaypoints(value: unknown): FlowWaypoint[] | undefined`
  - `export function polylinePath(points: FlowWaypoint[]): string`
  - `export function polylineLabelPoint(points: FlowWaypoint[]): FlowWaypoint`
  - `export function insertWaypoint(points: FlowWaypoint[], point: FlowWaypoint): FlowWaypoint[]`
  - `export function shouldRemoveWaypoint(point: FlowWaypoint, source: FlowWaypoint, target: FlowWaypoint, radius = WAYPOINT_REMOVE_RADIUS): boolean`

- [ ] **Step 1: Write the failing tests**

Add to `web/src/canvas/graph.test.ts` (imports from `./graph`):

```typescript
it("normalizes waypoints by snapping and dropping invalid points", () => {
  expect(
    normalizeWaypoints([
      { x: 48, y: 61 },
      { x: "nope", y: 20 },
      { x: Number.NaN, y: 20 },
      null,
    ]),
  ).toEqual([{ x: 40, y: 60 }]);
  expect(normalizeWaypoints([])).toBeUndefined();
  expect(normalizeWaypoints(undefined)).toBeUndefined();
});

it("builds an M/L polyline and a label point on the path", () => {
  expect(polylinePath([
    { x: 0, y: 0 },
    { x: 100, y: 0 },
    { x: 100, y: 80 },
  ])).toBe("M 0,0 L 100,0 L 100,80");
  expect(polylineLabelPoint([
    { x: 0, y: 0 },
    { x: 100, y: 0 },
  ])).toEqual({ x: 50, y: 0 });
});

it("inserts a waypoint on the nearest segment and removes near endpoints", () => {
  const ends = [
    { x: 0, y: 0 },
    { x: 200, y: 0 },
  ];
  expect(insertWaypoint(ends, { x: 100, y: 40 })).toEqual([
    { x: 0, y: 0 },
    { x: 100, y: 40 },
    { x: 200, y: 0 },
  ]);
  expect(shouldRemoveWaypoint({ x: 5, y: 3 }, { x: 0, y: 0 }, { x: 200, y: 0 })).toBe(true);
  expect(shouldRemoveWaypoint({ x: 100, y: 40 }, { x: 0, y: 0 }, { x: 200, y: 0 })).toBe(false);
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd web; npx vitest run src/canvas/graph.test.ts -t "normalizes waypoints|builds an M/L|inserts a waypoint"`

Expected: FAIL (exports not found)

- [ ] **Step 3: Implement helpers in `graph.ts`**

Place near `snapPoint` / handle helpers:

```typescript
export type FlowWaypoint = { x: number; y: number };

export const WAYPOINT_REMOVE_RADIUS = 24;

export function normalizeWaypoints(value: unknown): FlowWaypoint[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const points: FlowWaypoint[] = [];
  for (const row of value) {
    if (!row || typeof row !== "object") continue;
    const x = Number((row as { x?: unknown }).x);
    const y = Number((row as { y?: unknown }).y);
    if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
    points.push(snapPoint(x, y));
  }
  return points.length > 0 ? points : undefined;
}

export function polylinePath(points: FlowWaypoint[]): string {
  if (points.length === 0) return "";
  const [first, ...rest] = points;
  return [`M ${first!.x},${first!.y}`, ...rest.map((p) => `L ${p.x},${p.y}`)].join(" ");
}

export function polylineLabelPoint(points: FlowWaypoint[]): FlowWaypoint {
  if (points.length === 0) return { x: 0, y: 0 };
  if (points.length === 1) return points[0]!;
  const i = Math.floor((points.length - 1) / 2);
  const a = points[i]!;
  const b = points[i + 1] ?? a;
  return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
}

function dist2(a: FlowWaypoint, b: FlowWaypoint): number {
  const dx = a.x - b.x;
  const dy = a.y - b.y;
  return dx * dx + dy * dy;
}

function distToSegment(p: FlowWaypoint, a: FlowWaypoint, b: FlowWaypoint): number {
  const abx = b.x - a.x;
  const aby = b.y - a.y;
  const apx = p.x - a.x;
  const apy = p.y - a.y;
  const ab2 = abx * abx + aby * aby;
  const t = ab2 === 0 ? 0 : Math.max(0, Math.min(1, (apx * abx + apy * aby) / ab2));
  return dist2(p, { x: a.x + abx * t, y: a.y + aby * t });
}

/** `points` is the full chain including source and target endpoints. */
export function insertWaypoint(points: FlowWaypoint[], point: FlowWaypoint): FlowWaypoint[] {
  const snapped = snapPoint(point.x, point.y);
  if (points.length < 2) return [...points, snapped];
  let bestSeg = 0;
  let best = Number.POSITIVE_INFINITY;
  for (let i = 0; i < points.length - 1; i++) {
    const d = distToSegment(snapped, points[i]!, points[i + 1]!);
    if (d < best) {
      best = d;
      bestSeg = i;
    }
  }
  return [...points.slice(0, bestSeg + 1), snapped, ...points.slice(bestSeg + 1)];
}

export function shouldRemoveWaypoint(
  point: FlowWaypoint,
  source: FlowWaypoint,
  target: FlowWaypoint,
  radius = WAYPOINT_REMOVE_RADIUS,
): boolean {
  const r2 = radius * radius;
  return dist2(point, source) <= r2 || dist2(point, target) <= r2;
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd web; npx vitest run src/canvas/graph.test.ts -t "normalizes waypoints|builds an M/L|inserts a waypoint"`

Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add web/src/canvas/graph.ts web/src/canvas/graph.test.ts
git commit -m "Add flow waypoint geometry helpers with snap and insert/remove rules."
```

---

### Task 2: Persist and project waypoints on flows

**Files:**
- Modify: `web/src/canvas/graph.ts` (`GraphEdge`, `ProjectedFlow`, `projectFlows`, `architectureFromGraph`)
- Test: `web/src/canvas/graph.test.ts`

**Interfaces:**
- Consumes: `normalizeWaypoints`
- Produces: `ProjectedFlow.waypoints?: FlowWaypoint[]`; `GraphEdge.data.waypoints?: FlowWaypoint[]`

- [ ] **Step 1: Write the failing test**

```typescript
it("persists and projects flow waypoints beside handle sides", () => {
  const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
  const next = architectureFromGraph(
    [
      {
        id: "internet",
        type: "element",
        position: { x: 48, y: 140 },
        data: { label: "Internet", type: "external_entity" },
      },
      {
        id: "api",
        type: "element",
        position: { x: 280, y: 140 },
        data: { label: "API", type: "process" },
      },
    ],
    [
      {
        id: "flow-1",
        source: "internet",
        target: "api",
        sourceHandle: "right",
        targetHandle: "left",
        label: "HTTPS",
        data: {
          authentication_json: '{"required":false}',
          encryption_json: '{"enabled":true}',
          waypoints: [{ x: 200, y: 80 }],
        },
      },
    ],
    current,
  );
  expect(JSON.parse(next.flows[0]!.properties_json)).toMatchObject({
    source_handle: "right",
    target_handle: "left",
    waypoints: [{ x: 200, y: 80 }],
  });
  const projected = projectFlows(next.flows, new Map(), new Map());
  expect(projected[0]?.waypoints).toEqual([{ x: 200, y: 80 }]);

  const cleared = architectureFromGraph(
    [
      {
        id: "internet",
        type: "element",
        position: { x: 48, y: 140 },
        data: { label: "Internet", type: "external_entity" },
      },
      {
        id: "api",
        type: "element",
        position: { x: 280, y: 140 },
        data: { label: "API", type: "process" },
      },
    ],
    [
      {
        id: "flow-1",
        source: "internet",
        target: "api",
        sourceHandle: "right",
        targetHandle: "left",
        label: "HTTPS",
        data: {
          authentication_json: '{"required":false}',
          encryption_json: '{"enabled":true}',
          waypoints: [],
        },
      },
    ],
    next,
  );
  expect(JSON.parse(cleared.flows[0]!.properties_json).waypoints).toBeUndefined();
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd web; npx vitest run src/canvas/graph.test.ts -t "persists and projects flow waypoints"`

Expected: FAIL (`waypoints` missing)

- [ ] **Step 3: Wire types and projection**

Update:

```typescript
export type GraphEdge = {
  id: string;
  source: string;
  target: string;
  sourceHandle?: string | null;
  targetHandle?: string | null;
  label?: unknown;
  data?: {
    authentication_json?: string;
    encryption_json?: string;
    waypoints?: FlowWaypoint[];
  };
};

export type ProjectedFlow = {
  // ...existing fields...
  waypoints?: FlowWaypoint[];
};
```

In `projectFlows`, add:

```typescript
waypoints: normalizeWaypoints(properties.waypoints),
```

In `architectureFromGraph` edge mapping, after handle merge:

```typescript
const waypoints =
  normalizeWaypoints(e.data?.waypoints) ?? normalizeWaypoints(properties.waypoints);
if (waypoints) properties.waypoints = waypoints;
else delete properties.waypoints;
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd web; npx vitest run src/canvas/graph.test.ts -t "persists and projects flow waypoints"`

Expected: PASS  
Also run full file: `cd web; npx vitest run src/canvas/graph.test.ts` → all pass

- [ ] **Step 5: Commit**

```bash
git add web/src/canvas/graph.ts web/src/canvas/graph.test.ts
git commit -m "Persist flow waypoints in properties_json through graph projection."
```

---

### Task 3: Canvas persist context

**Files:**
- Create: `web/src/canvas/canvas-context.tsx`
- Modify: `web/src/canvas/ArchitectureCanvas.tsx`

**Interfaces:**
- Produces:
  - `CanvasSheetContext` with `{ locked: boolean; persistView: () => void }`
  - `useCanvasSheet(): CanvasSheetContextValue`

- [ ] **Step 1: Create context module**

`web/src/canvas/canvas-context.tsx`:

```tsx
import { createContext, useContext } from "react";

export type CanvasSheetContextValue = {
  locked: boolean;
  persistView: () => void;
};

const CanvasSheetContext = createContext<CanvasSheetContextValue>({
  locked: false,
  persistView: () => {},
});

export function CanvasSheetProvider({
  value,
  children,
}: {
  value: CanvasSheetContextValue;
  children: React.ReactNode;
}) {
  return <CanvasSheetContext.Provider value={value}>{children}</CanvasSheetContext.Provider>;
}

export function useCanvasSheet(): CanvasSheetContextValue {
  return useContext(CanvasSheetContext);
}
```

- [ ] **Step 2: Wrap ReactFlow children / stage with provider**

In `CanvasInner`, after `persistView` exists:

```tsx
const sheetCtx = useMemo(
  () => ({ locked, persistView }),
  [locked, persistView],
);
```

Wrap the `canvas-stage` content (or the `ReactFlow` tree) with:

```tsx
<CanvasSheetProvider value={sheetCtx}>...</CanvasSheetProvider>
```

No new unit test required beyond typecheck; behavior covered when edges use it.

- [ ] **Step 3: Typecheck**

Run: `cd web; npx tsc -p tsconfig.app.json --noEmit`

Expected: exit 0

- [ ] **Step 4: Commit**

```bash
git add web/src/canvas/canvas-context.tsx web/src/canvas/ArchitectureCanvas.tsx
git commit -m "Provide canvas sheet context for locked state and persistView."
```

---

### Task 4: FlowEdgeView polyline + waypoint interaction

**Files:**
- Modify: `web/src/canvas/edges.tsx`
- Modify: `web/src/canvas/ArchitectureCanvas.tsx` (`toEdges` data.waypoints)
- Modify: `web/src/styles.css`
- Modify: `web/src/styles.test.ts`
- Modify: `docs/07-frontend-design.md`

**Interfaces:**
- Consumes: `normalizeWaypoints`, `polylinePath`, `polylineLabelPoint`, `insertWaypoint`, `shouldRemoveWaypoint`, `snapPoint`, `useCanvasSheet`
- Produces: interactive selected-edge waypoint UI

- [ ] **Step 1: Write CSS presence test**

In `web/src/styles.test.ts`:

```typescript
it("styles selected flow waypoint handles under the canvas desk", () => {
  expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-waypoint/);
  expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-waypoint-ghost/);
});
```

Run: `cd web; npx vitest run src/styles.test.ts -t "waypoint"`  
Expected: FAIL

- [ ] **Step 2: Add CSS under `.canvas-desk`**

```css
.canvas-desk .flow-waypoint {
  position: absolute;
  width: 10px;
  height: 10px;
  margin-left: -5px;
  margin-top: -5px;
  border: 1.5px solid var(--ink);
  border-radius: 50%;
  background: var(--sheet);
  pointer-events: all;
  cursor: grab;
  z-index: 6;
}
.canvas-desk .flow-waypoint-ghost {
  opacity: 0.45;
}
.canvas-desk .flow-waypoint:active {
  cursor: grabbing;
}
```

- [ ] **Step 3: Pass waypoints in `toEdges`**

In `ArchitectureCanvas.tsx` `toEdges` `data` object:

```typescript
data: {
  authentication_json: flow.authentication_json,
  encryption_json: flow.encryption_json,
  overlay: flow.overlay,
  issue: flow.issue,
  crosses: flow.crosses,
  waypoints: flow.waypoints,
},
```

Extend `FlowEdgeData`:

```typescript
export type FlowEdgeData = {
  authentication_json?: string;
  encryption_json?: string;
  overlay?: OverlayMark;
  issue?: IssueMark;
  crosses?: boolean;
  waypoints?: FlowWaypoint[];
};
```

- [ ] **Step 4: Implement `FlowEdgeView` behavior**

Replace path construction and add handles (keep existing label select):

```tsx
import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  // ...
} from "@xyflow/react";
import {
  insertWaypoint,
  normalizeWaypoints,
  polylineLabelPoint,
  polylinePath,
  shouldRemoveWaypoint,
  snapPoint,
  type FlowWaypoint,
} from "./graph";
import { useCanvasSheet } from "./canvas-context";

// Inside FlowEdgeView:
const { locked, persistView } = useCanvasSheet();
const { setEdges, setNodes, screenToFlowPosition } = useReactFlow();
const waypoints = normalizeWaypoints(data?.waypoints) ?? [];
const chain: FlowWaypoint[] = [
  { x: sourceX, y: sourceY },
  ...waypoints,
  { x: targetX, y: targetY },
];

let path: string;
let labelX: number;
let labelY: number;
if (waypoints.length === 0) {
  [path, labelX, labelY] = getBezierPath({
    sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition,
  });
} else {
  path = polylinePath(chain);
  const mid = polylineLabelPoint(chain);
  labelX = mid.x;
  labelY = mid.y;
}

const updateWaypoints = (next: FlowWaypoint[] | undefined) => {
  setEdges((edges) =>
    edges.map((edge) =>
      edge.id === id
        ? { ...edge, data: { ...edge.data, waypoints: next } }
        : edge,
    ),
  );
};

const onPathDoubleClick = (event: ReactMouseEvent) => {
  if (locked) return;
  event.stopPropagation();
  const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
  const snapped = snapPoint(p.x, p.y);
  const nextChain = insertWaypoint(chain, snapped);
  const inner = nextChain.slice(1, -1);
  updateWaypoints(normalizeWaypoints(inner));
  persistView();
};

// Ghost midpoint when selected && !locked && waypoints.length === 0
// Real waypoints when selected && !locked && waypoints.length > 0
// Drag: pointerdown → window pointermove/up; on move updateWaypoints; on up shouldRemoveWaypoint then persistView
```

Implementation details the implementer must follow:

1. Wrap interaction: `BaseEdge` does not expose double-click; add a sibling transparent `<path d={path} fill="none" strokeWidth={24} stroke="transparent" className="flow-edge-hit" onDoubleClick={...} />` (or set `interactionWidth` and attach listeners via a custom path). Prefer an explicit hit path with `onDoubleClick` + existing `interactionWidth` on `BaseEdge` for hit area—if double-click does not fire on `BaseEdge`, use the sibling path.
2. Ghost handle position: `{ x: labelX, y: labelY }` from bezier.
3. Dragging ghost: first `pointermove` writes `waypoints: [snapped]`.
4. Dragging index `i`: update `waypoints[i]`; on pointerup if `shouldRemoveWaypoint(pt, chain[0], chain[chain.length-1])` then splice out and `normalizeWaypoints`.
5. Always `event.stopPropagation()` / `preventDefault` on handle pointerdown so the pane does not pan.
6. Do not change `onSelectionChange` wiring.

- [ ] **Step 5: Run tests + typecheck**

```bash
cd web
npx vitest run src/canvas/graph.test.ts src/styles.test.ts
npx tsc -p tsconfig.app.json --noEmit
```

Expected: all pass, exit 0

- [ ] **Step 6: Update docs**

In `docs/07-frontend-design.md` Canvas section, extend the custom flow edges bullet:

> Selected flows show draggable waypoints (ghost midpoint when straight); double-click the path to add a point; drag a point onto an endpoint to remove it. Waypoints snap to the 20px grid and persist in flow `properties_json`.

- [ ] **Step 7: Manual acceptance checklist** (implementer or human)

1. Select flow → ghost midpoint; drag → bend persists after reload  
2. Double-click path → extra point; drag reshapes  
3. Drag point to endpoint → removed; last removal restores bezier  
4. Locked model → no handles / no double-click add  
5. Flow select + Delete still work; handle sides still persist  

- [ ] **Step 8: Commit**

```bash
git add web/src/canvas/edges.tsx web/src/canvas/ArchitectureCanvas.tsx web/src/styles.css web/src/styles.test.ts docs/07-frontend-design.md
git commit -m "Enable draggable multipoint bends on architecture data flows."
```

---

## Spec coverage check

| Spec requirement | Task |
|------------------|------|
| Midpoint ghost + multi waypoints | Task 4 |
| Double-click add | Task 4 (+ `insertWaypoint` Task 1) |
| Drag near endpoint remove (24px) | Task 1 + 4 |
| Persist `properties_json.waypoints` | Task 2 |
| Omit key when empty | Task 2 |
| Absolute coords + snap 20 | Task 1 |
| Bezier default / polyline when bent | Task 4 |
| Context for locked + persistView | Task 3 |
| Docs + CSS scope | Task 4 |
| Unit tests listed in spec | Tasks 1–2, 4 |

## Placeholder / consistency review

- Types use `FlowWaypoint` everywhere (`x`/`y` numbers).
- `normalizeWaypoints` → `undefined` when empty; persist deletes key.
- No third-party edge libraries.
- `WAYPOINT_REMOVE_RADIUS = 24` matches spec.
