export type Rect = {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
};

export type Membership = { boundary_id: string; element_id: string };

export type OverlayMark = { count: number; severity: string };

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function containsPoint(rect: Rect, x: number, y: number): boolean {
  return x >= rect.x && x <= rect.x + rect.width && y >= rect.y && y <= rect.y + rect.height;
}

export function centerOf(rect: Pick<Rect, "x" | "y" | "width" | "height">) {
  return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
}

export function membershipsFromGeometry(elements: Rect[], boundaries: Rect[]): Membership[] {
  const memberships: Membership[] = [];
  for (const el of elements) {
    const { x, y } = centerOf(el);
    for (const boundary of boundaries) {
      if (containsPoint(boundary, x, y)) {
        memberships.push({ boundary_id: boundary.id, element_id: el.id });
      }
    }
  }
  return memberships;
}

export function nestedParentId(boundary: Rect, others: Rect[]): string | null {
  const { x, y } = centerOf(boundary);
  const area = (r: Rect) => r.width * r.height;
  const selfArea = area(boundary);
  const parents = others
    .filter((other) => other.id !== boundary.id && area(other) > selfArea && containsPoint(other, x, y))
    .sort((a, b) => area(a) - area(b));
  return parents[0]?.id ?? null;
}

export function flowCrossesTrustBoundary(
  sourceId: string,
  targetId: string,
  memberships: Membership[],
): boolean {
  const boundsOf = (id: string) =>
    new Set(memberships.filter((m) => m.element_id === id).map((m) => m.boundary_id));
  const source = boundsOf(sourceId);
  const target = boundsOf(targetId);
  if (source.size !== target.size) return true;
  for (const id of source) {
    if (!target.has(id)) return true;
  }
  return false;
}

export function applyBoundaryDelta<T extends { id: string; x: number; y: number }>(
  elements: T[],
  memberships: Membership[],
  boundaryId: string,
  dx: number,
  dy: number,
): T[] {
  const members = new Set(
    memberships.filter((m) => m.boundary_id === boundaryId).map((m) => m.element_id),
  );
  return elements.map((el) => (members.has(el.id) ? { ...el, x: el.x + dx, y: el.y + dy } : el));
}

export function overlayByElement(
  records: Array<{ status: string; severity: string; affected_element_ids_json: string }>,
): Map<string, OverlayMark> {
  const marks = new Map<string, OverlayMark>();
  for (const record of records) {
    if (record.status === "rejected" || record.status === "suppressed") continue;
    for (const id of parseAffectedIds(record.affected_element_ids_json)) {
      const prev = marks.get(id);
      const nextRank = SEVERITY_RANK[record.severity] ?? 0;
      const prevRank = SEVERITY_RANK[prev?.severity ?? ""] ?? -1;
      marks.set(id, {
        count: (prev?.count ?? 0) + 1,
        severity: nextRank >= prevRank ? record.severity : prev!.severity,
      });
    }
  }
  return marks;
}

export function parseAffectedIds(raw: string): string[] {
  try {
    const value = JSON.parse(raw) as unknown;
    return Array.isArray(value) ? value.map(String) : [];
  } catch {
    return [];
  }
}

export function parseJsonObject(raw: string): Record<string, unknown> {
  try {
    const value = JSON.parse(raw) as unknown;
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function readFlag(raw: string, path: string[], fallback = false): boolean {
  let cursor: unknown = parseJsonObject(raw);
  for (const key of path) {
    if (!cursor || typeof cursor !== "object" || Array.isArray(cursor)) return fallback;
    cursor = (cursor as Record<string, unknown>)[key];
  }
  return typeof cursor === "boolean" ? cursor : fallback;
}

export function writeFlag(raw: string, path: string[], value: boolean): string {
  const root = parseJsonObject(raw);
  let cursor: Record<string, unknown> = root;
  for (const key of path.slice(0, -1)) {
    const next = cursor[key];
    if (!next || typeof next !== "object" || Array.isArray(next)) {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  const last = path[path.length - 1];
  if (last) cursor[last] = value;
  return JSON.stringify(root);
}
