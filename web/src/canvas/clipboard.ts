import type { Architecture } from "../api";
import { GRID_SIZE, parseJsonObject } from "./graph";

export type CanvasFragment = {
  elements: Architecture["elements"];
  flows: Architecture["flows"];
  boundaries: Architecture["boundaries"];
  memberships: Architecture["memberships"];
};

export function fragmentFromSelection(arch: Architecture, ids: string[]): CanvasFragment | null {
  const selected = new Set(ids);
  const elements = arch.elements.filter((el) => selected.has(el.id)).map(cloneRow);
  const boundaries = arch.boundaries.filter((b) => selected.has(b.id)).map(cloneRow);
  const selectedFlows = arch.flows.filter((flow) => selected.has(flow.id)).map(cloneRow);
  const elementIds = new Set(elements.map((el) => el.id));

  for (const flow of selectedFlows) {
    for (const endpoint of [flow.source_id, flow.target_id]) {
      if (elementIds.has(endpoint)) continue;
      const row = arch.elements.find((el) => el.id === endpoint);
      if (!row) continue;
      elements.push(cloneRow(row));
      elementIds.add(row.id);
    }
  }

  const flows = [
    ...arch.flows.filter((flow) => elementIds.has(flow.source_id) && elementIds.has(flow.target_id)).map(cloneRow),
  ];
  const flowIds = new Set(flows.map((flow) => flow.id));
  for (const flow of selectedFlows) {
    if (flowIds.has(flow.id)) continue;
    if (!elementIds.has(flow.source_id) || !elementIds.has(flow.target_id)) continue;
    flows.push(flow);
    flowIds.add(flow.id);
  }

  const boundaryIds = new Set(boundaries.map((b) => b.id));
  const memberships = arch.memberships
    .filter((m) => elementIds.has(m.element_id) && boundaryIds.has(m.boundary_id))
    .map((m) => ({ ...m }));

  if (elements.length === 0 && boundaries.length === 0 && flows.length === 0) return null;
  return { elements, flows, boundaries, memberships };
}

export function cloneFragment(
  fragment: CanvasFragment,
  offset: number = GRID_SIZE,
  nextId: () => string = () => crypto.randomUUID(),
): { pasted: CanvasFragment; nextClipboard: CanvasFragment } {
  const elementIds = new Map<string, string>();
  const boundaryIds = new Map<string, string>();
  const elements = fragment.elements.map((el) => {
    const id = nextId();
    elementIds.set(el.id, id);
    return { ...cloneRow(el), id, position_x: el.position_x + offset, position_y: el.position_y + offset };
  });
  const flows = fragment.flows.flatMap((flow) => {
    const source_id = elementIds.get(flow.source_id);
    const target_id = elementIds.get(flow.target_id);
    if (!source_id || !target_id) return [];
    return [
      {
        ...cloneRow(flow),
        id: nextId(),
        source_id,
        target_id,
        properties_json: offsetFlowProperties(flow.properties_json, offset),
      },
    ];
  });
  const boundaries = fragment.boundaries.map((b) => {
    const id = nextId();
    boundaryIds.set(b.id, id);
    return { ...cloneRow(b), id, position_x: b.position_x + offset, position_y: b.position_y + offset };
  });
  const memberships = fragment.memberships.flatMap((m) => {
    const boundary_id = boundaryIds.get(m.boundary_id);
    const element_id = elementIds.get(m.element_id);
    if (!boundary_id || !element_id) return [];
    return [{ boundary_id, element_id }];
  });
  const pasted = { elements, flows, boundaries, memberships };
  return { pasted, nextClipboard: JSON.parse(JSON.stringify(pasted)) as CanvasFragment };
}

function offsetFlowProperties(raw: string, offset: number): string {
  const properties = parseJsonObject(raw);
  // `label_along` is a fraction of the flow's own length, so pasting an offset
  // flow keeps the name at the same place on the line without touching it.
  if (!Array.isArray(properties.waypoints)) return JSON.stringify(properties);
  properties.waypoints = properties.waypoints.map((row) => offsetPoint(row, offset) ?? row);
  return JSON.stringify(properties);
}

/** Shift one `{ x, y }` sheet point; anything malformed passes through untouched. */
function offsetPoint(value: unknown, offset: number): { x: number; y: number } | null {
  if (!value || typeof value !== "object") return null;
  const point = value as { x?: unknown; y?: unknown };
  const x = Number(point.x);
  const y = Number(point.y);
  if (!Number.isFinite(x) || !Number.isFinite(y)) return null;
  return { ...point, x: x + offset, y: y + offset };
}

function cloneRow<T>(row: T): T {
  return JSON.parse(JSON.stringify(row)) as T;
}
