import type { Architecture } from "../api";

export const ELEMENT_SIZE = { width: 180, height: 72 };
export const TEXT_STAMP_SIZE = { width: 220, height: 100 };
export const BOUNDARY_SIZE = { width: 480, height: 280 };

export function stampSizeFor(type: string): { width: number; height: number } {
  return type === "text" ? TEXT_STAMP_SIZE : ELEMENT_SIZE;
}

export function isFlowStamp(type?: string | null): boolean {
  return type !== "text";
}

export type Rect = {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  shape?: "box" | "line";
};

export type Membership = { boundary_id: string; element_id: string };

export type OverlayMark = { count: number; severity: string };

export type IssueMark = { count: number; level: string };

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function defaultLineBoundaryPoints(): FlowWaypoint[] {
  return [
    { x: 0, y: 0.5 },
    { x: 1, y: 0.5 },
  ];
}

export function clampUnit(n: number): number {
  if (!Number.isFinite(n)) return 0.5;
  return Math.max(0, Math.min(1, n));
}

export function normalizeLinePoints(value: unknown): FlowWaypoint[] {
  if (!Array.isArray(value)) return defaultLineBoundaryPoints();
  const points: FlowWaypoint[] = [];
  for (const row of value) {
    if (!row || typeof row !== "object") continue;
    const x = Number((row as { x?: unknown }).x);
    const y = Number((row as { y?: unknown }).y);
    if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
    points.push({ x: clampUnit(x), y: clampUnit(y) });
  }
  return points.length >= 2 ? points : defaultLineBoundaryPoints();
}

export function linePointsToSheet(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  points: FlowWaypoint[],
): FlowWaypoint[] {
  return points.map((point) => ({
    x: rect.x + point.x * rect.width,
    y: rect.y + point.y * rect.height,
  }));
}

export function sheetPointToLine(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  point: FlowWaypoint,
): FlowWaypoint {
  return {
    x: rect.width === 0 ? 0.5 : clampUnit((point.x - rect.x) / rect.width),
    y: rect.height === 0 ? 0.5 : clampUnit((point.y - rect.y) / rect.height),
  };
}

function segmentsIntersect(a: FlowWaypoint, b: FlowWaypoint, c: FlowWaypoint, d: FlowWaypoint): boolean {
  const orient = (p: FlowWaypoint, q: FlowWaypoint, r: FlowWaypoint) =>
    (q.y - p.y) * (r.x - q.x) - (q.x - p.x) * (r.y - q.y);
  const onSeg = (p: FlowWaypoint, q: FlowWaypoint, r: FlowWaypoint) =>
    Math.min(p.x, q.x) <= r.x &&
    r.x <= Math.max(p.x, q.x) &&
    Math.min(p.y, q.y) <= r.y &&
    r.y <= Math.max(p.y, q.y);
  const o1 = orient(a, b, c);
  const o2 = orient(a, b, d);
  const o3 = orient(c, d, a);
  const o4 = orient(c, d, b);
  if (o1 === 0 && onSeg(a, b, c)) return true;
  if (o2 === 0 && onSeg(a, b, d)) return true;
  if (o3 === 0 && onSeg(c, d, a)) return true;
  if (o4 === 0 && onSeg(c, d, b)) return true;
  return (o1 > 0) !== (o2 > 0) && (o3 > 0) !== (o4 > 0);
}

export function polylineIntersectsSegment(
  points: FlowWaypoint[],
  from: FlowWaypoint,
  to: FlowWaypoint,
): boolean {
  for (let i = 0; i < points.length - 1; i++) {
    if (segmentsIntersect(points[i]!, points[i + 1]!, from, to)) return true;
  }
  return false;
}

export function pointOnBoundaryPolyline(
  points: FlowWaypoint[],
  x: number,
  y: number,
  thickness = 12,
): boolean {
  if (points.length < 2) return false;
  const r2 = thickness * thickness;
  const p = { x, y };
  for (let i = 0; i < points.length - 1; i++) {
    if (distToSegment(p, points[i]!, points[i + 1]!) <= r2) return true;
  }
  return false;
}

export function isLineBoundary(value: { shape?: string; properties_json?: string } | null | undefined): boolean {
  if (!value) return false;
  if (value.shape === "line") return true;
  if (!value.properties_json) return false;
  return parseJsonObject(value.properties_json).shape === "line";
}

export function containsPoint(rect: Rect, x: number, y: number): boolean {
  return x >= rect.x && x <= rect.x + rect.width && y >= rect.y && y <= rect.y + rect.height;
}

export function centerOf(rect: Pick<Rect, "x" | "y" | "width" | "height">) {
  return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 };
}

export const GRID_SIZE = 20;

export function snapPoint(x: number, y: number, grid = GRID_SIZE): { x: number; y: number } {
  const size = grid > 0 ? grid : GRID_SIZE;
  return {
    x: Math.round(x / size) * size,
    y: Math.round(y / size) * size,
  };
}

/** Snap a flow-space point for pane placement (top-left of a new stamp). */
export function snapFlowPoint(x: number, y: number): { x: number; y: number } {
  return snapPoint(x, y);
}

export function resolveStampPosition(
  at: { x: number; y: number } | undefined,
  auto: { x: number; y: number },
): { x: number; y: number } {
  return at ? snapFlowPoint(at.x, at.y) : auto;
}

export type FlowWaypoint = { x: number; y: number };

/**
 * Where a data flow's name box sits along its own line: 0 is the source end of
 * the chain, 1 the target end. Keeping it as a fraction of arc length (rather
 * than a sheet coordinate) is what stops the name from drifting off the flow.
 */
export type FlowLabelAlong = number;

/** Ends of the line a name box may not slide past, so it stays clear of the stamps. */
export const LABEL_ALONG_MARGIN = 24;

const LABEL_ALONG_PRECISION = 10_000;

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

export function clampLabelAlong(value: number): FlowLabelAlong {
  if (!Number.isFinite(value)) return 0.5;
  return Math.round(Math.min(1, Math.max(0, value)) * LABEL_ALONG_PRECISION) / LABEL_ALONG_PRECISION;
}

/**
 * A stored name-box position as an arc-length fraction. Anything that is not a
 * number in `[0, 1]` is rejected, which is how a reset cleans the property out.
 */
export function normalizeLabelAlong(value: unknown): FlowLabelAlong | undefined {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) return undefined;
  return clampLabelAlong(value);
}

/** Cumulative arc length at each chain point, so a fraction can be resolved to a point. */
function chainLengths(chain: FlowWaypoint[]): number[] {
  const lengths: number[] = [0];
  for (let i = 1; i < chain.length; i++) {
    const a = chain[i - 1]!;
    const b = chain[i]!;
    lengths.push(lengths[i - 1]! + Math.hypot(b.x - a.x, b.y - a.y));
  }
  return lengths;
}

/** Sheet point `along` the chain: `0` at the source, `1` at the target. */
export function pointAlongChain(chain: FlowWaypoint[], along: number): FlowWaypoint {
  if (chain.length === 0) return { x: 0, y: 0 };
  if (chain.length === 1) return { ...chain[0]! };
  const lengths = chainLengths(chain);
  const total = lengths[lengths.length - 1]!;
  if (total <= 0) return { ...chain[0]! };
  const target = Math.min(1, Math.max(0, along)) * total;
  for (let i = 1; i < chain.length; i++) {
    if (lengths[i]! < target) continue;
    const span = lengths[i]! - lengths[i - 1]!;
    const t = span <= 0 ? 0 : (target - lengths[i - 1]!) / span;
    const a = chain[i - 1]!;
    const b = chain[i]!;
    return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
  }
  return { ...chain[chain.length - 1]! };
}

/**
 * Fraction of the chain closest to a sheet point, with a margin at both ends so
 * a dragged name box cannot slide under the stamps it connects.
 */
export function labelAlongForPoint(chain: FlowWaypoint[], point: FlowWaypoint): FlowLabelAlong {
  if (chain.length < 2) return 0.5;
  const lengths = chainLengths(chain);
  const total = lengths[lengths.length - 1]!;
  if (total <= 0) return 0.5;
  let bestLength = 0;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (let i = 1; i < chain.length; i++) {
    const a = chain[i - 1]!;
    const b = chain[i]!;
    const abx = b.x - a.x;
    const aby = b.y - a.y;
    const ab2 = abx * abx + aby * aby;
    const t = ab2 <= 0 ? 0 : Math.max(0, Math.min(1, ((point.x - a.x) * abx + (point.y - a.y) * aby) / ab2));
    const px = a.x + abx * t;
    const py = a.y + aby * t;
    const distance = (point.x - px) ** 2 + (point.y - py) ** 2;
    if (distance >= bestDistance) continue;
    bestDistance = distance;
    bestLength = lengths[i - 1]! + Math.sqrt(ab2) * t;
  }
  // The margin is a sheet distance, so a short line never becomes all margin.
  const margin = Math.min(0.45, LABEL_ALONG_MARGIN / total);
  return clampLabelAlong(Math.min(1 - margin, Math.max(margin, bestLength / total)));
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

/** Catmull-Rom → cubic Bezier SVG path through sheet points (source…waypoints…target). */
export function smoothFlowPath(points: FlowWaypoint[]): { path: string; label: FlowWaypoint } {
  if (points.length === 0) return { path: "", label: { x: 0, y: 0 } };
  if (points.length === 1) {
    const only = points[0]!;
    return { path: `M ${only.x},${only.y}`, label: only };
  }
  if (points.length === 2) {
    const a = points[0]!;
    const b = points[1]!;
    return {
      path: `M ${a.x},${a.y} L ${b.x},${b.y}`,
      label: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 },
    };
  }
  let path = `M ${points[0]!.x},${points[0]!.y}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i === 0 ? 0 : i - 1]!;
    const p1 = points[i]!;
    const p2 = points[i + 1]!;
    const p3 = points[i + 2] ?? p2;
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;
    path += ` C ${cp1x},${cp1y} ${cp2x},${cp2y} ${p2.x},${p2.y}`;
  }
  return { path, label: polylineLabelPoint(points) };
}

/** Map unit-space line-boundary points into the node box and draw the same cubic as data flows. */
export function lineBoundaryPath(
  unitPoints: FlowWaypoint[],
  size: { width: number; height: number },
): string {
  const width = size.width > 0 ? size.width : 1;
  const height = size.height > 0 ? size.height : 1;
  const local = normalizeLinePoints(unitPoints).map((point) => ({
    x: point.x * width,
    y: point.y * height,
  }));
  return smoothFlowPath(local).path;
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

export function removeLineBoundaryVertex(points: FlowWaypoint[], index: number): FlowWaypoint[] {
  const chain = normalizeLinePoints(points);
  if (index <= 0 || index >= chain.length - 1 || chain.length <= 2) return chain;
  return normalizeLinePoints(chain.filter((_, i) => i !== index));
}

export function dropLineBoundaryPoint(
  points: FlowWaypoint[],
  index: number,
  dropped: FlowWaypoint,
  size: { width: number; height: number },
): FlowWaypoint[] {
  const chain = normalizeLinePoints(points);
  if (index < 0 || index >= chain.length) return chain;
  const next = chain.map((point, i) => (i === index ? { x: clampUnit(dropped.x), y: clampUnit(dropped.y) } : point));
  if (index === 0 || index === next.length - 1 || next.length <= 2) return normalizeLinePoints(next);
  const local = { x: 0, y: 0, width: size.width > 0 ? size.width : 1, height: size.height > 0 ? size.height : 1 };
  const sheet = linePointsToSheet(local, next);
  const droppedSheet = sheet[index]!;
  const nearOther = sheet.some((point, i) => i !== index && shouldRemoveWaypoint(droppedSheet, point, point));
  return nearOther ? removeLineBoundaryVertex(next, index) : normalizeLinePoints(next);
}

/** True when (x, y) sits on the hollow ring of a trust boundary (for hit-testing). */
export function pointOnBoundaryRing(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  x: number,
  y: number,
  thickness = 12,
): boolean {
  if (!containsPoint({ id: "", ...rect }, x, y)) return false;
  const inset = Math.max(0, thickness);
  const inner = {
    id: "",
    x: rect.x + inset,
    y: rect.y + inset,
    width: Math.max(0, rect.width - inset * 2),
    height: Math.max(0, rect.height - inset * 2),
  };
  if (inner.width <= 0 || inner.height <= 0) return true;
  return !containsPoint(inner, x, y);
}

export function membershipsFromGeometry(elements: Rect[], boundaries: Rect[]): Membership[] {
  const memberships: Membership[] = [];
  for (const el of elements) {
    const { x, y } = centerOf(el);
    for (const boundary of boundaries) {
      if (boundary.shape === "line") continue;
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

export function boundaryDepth(
  id: string,
  boundaries: Array<{ id: string; parent_id?: string | null }>,
): number {
  const byId = new Map(boundaries.map((boundary) => [boundary.id, boundary]));
  const seen = new Set<string>();
  let depth = 0;
  let current = byId.get(id);
  while (current?.parent_id && !seen.has(current.id)) {
    seen.add(current.id);
    depth += 1;
    current = byId.get(current.parent_id);
  }
  return depth;
}

export type ProjectedBoundary = {
  id: string;
  name: string;
  parent_id: string | null;
  position_x: number;
  position_y: number;
  width: number;
  height: number;
  properties_json: string;
};

export function projectBoundaries(
  graph: Array<{
    id: string;
    name: string;
    x: number;
    y: number;
    width: number;
    height: number;
    shape?: "box" | "line";
    points?: FlowWaypoint[];
    show_label?: boolean;
    properties_json?: string;
  }>,
  current: Array<{
    id: string;
    name: string;
    parent_id?: string | null;
    position_x?: number;
    position_y?: number;
    width?: number;
    height?: number;
    x?: number;
    y?: number;
    properties_json?: string;
  }>,
  options?: { allowEmpty?: boolean },
): ProjectedBoundary[] {
  if (graph.length === 0) {
    if (options?.allowEmpty) return [];
    return current.map((boundary) => ({
      id: boundary.id,
      name: boundary.name,
      parent_id: boundary.parent_id ?? null,
      position_x: boundary.position_x ?? boundary.x ?? 0,
      position_y: boundary.position_y ?? boundary.y ?? 0,
      width: boundary.width ?? 480,
      height: boundary.height ?? 280,
      properties_json: boundary.properties_json ?? "{}",
    }));
  }
  const rects = graph.map((zone) => ({
    id: zone.id,
    x: zone.x,
    y: zone.y,
    width: zone.width,
    height: zone.height,
    shape: zone.shape,
  }));
  const parentPool = rects.filter((rect) => rect.shape !== "line");
  return graph.map((zone) => {
    const prev = current.find((boundary) => boundary.id === zone.id);
    const rect = { id: zone.id, x: zone.x, y: zone.y, width: zone.width, height: zone.height, shape: zone.shape };
    const prevProps = parseJsonObject(prev?.properties_json ?? zone.properties_json ?? "{}");
    const line = zone.shape === "line" || prevProps.shape === "line";
    const properties = line
      ? {
          ...prevProps,
          shape: "line",
          points: normalizeLinePoints(zone.points ?? prevProps.points),
        }
      : prevProps;
    if (line) {
      const showLabel = zone.show_label ?? prevProps.show_label === true;
      if (showLabel) properties.show_label = true;
      else delete properties.show_label;
    }
    return {
      id: zone.id,
      name: zone.name || prev?.name || "Trust boundary",
      parent_id: nestedParentId(rect, parentPool),
      position_x: zone.x,
      position_y: zone.y,
      width: zone.width,
      height: zone.height,
      properties_json: JSON.stringify(properties),
    };
  });
}

const ZONE_PAD = 24;

export function placeNestedZone(
  parents: Array<{ id: string; x: number; y: number; width: number; height: number }>,
  child: { width: number; height: number },
  occupied: Array<{ id?: string; x: number; y: number; width: number; height: number }> = [],
): { x: number; y: number } {
  if (parents.length === 0) return snapPoint(36, 36);
  const area = (r: { width: number; height: number }) => r.width * r.height;
  const fits = parents
    .filter((parent) => parent.width >= child.width + ZONE_PAD * 2 && parent.height >= child.height + ZONE_PAD * 2)
    .sort((a, b) => area(a) - area(b));
  const host = fits[0] ?? [...parents].sort((a, b) => area(b) - area(a))[0];
  if (!host) return snapPoint(36, 36);
  const originX = fits[0] ? host.x + ZONE_PAD : host.x + 28;
  const originY = fits[0] ? host.y + ZONE_PAD : host.y + 28;
  const maxX = host.x + Math.max(0, host.width - child.width - ZONE_PAD);
  const maxY = host.y + Math.max(0, host.height - child.height - ZONE_PAD);
  const siblings = occupied.filter((rect) => rect.id !== host.id);
  const overlaps = (x: number, y: number) =>
    siblings.some(
      (rect) =>
        x < rect.x + rect.width &&
        x + child.width > rect.x &&
        y < rect.y + rect.height &&
        y + child.height > rect.y,
    );
  let x = originX;
  let y = originY;
  const step = 36;
  for (let i = 0; i < 48 && overlaps(x, y); i += 1) {
    x += step;
    if (x > maxX) {
      x = originX;
      y = Math.min(y + step, maxY);
    }
  }
  return snapPoint(x, y);
}

export function placeStampInZone(
  zones: Array<{ id: string; x: number; y: number; width: number; height: number }>,
  preferredId: string | null | undefined,
  size: { width: number; height: number },
  occupied: Array<{ x: number; y: number; width: number; height: number }> = [],
): { x: number; y: number } {
  const preferred = preferredId ? zones.find((zone) => zone.id === preferredId) : undefined;
  const host = preferred ?? [...zones].sort((a, b) => b.width * b.height - a.width * a.height)[0];
  const originX = host
    ? Math.min(host.x + ZONE_PAD, host.x + Math.max(0, host.width - size.width - ZONE_PAD))
    : 80;
  const originY = host
    ? Math.min(host.y + ZONE_PAD + 28, host.y + Math.max(0, host.height - size.height - ZONE_PAD))
    : 90;
  const maxX = host ? host.x + Math.max(0, host.width - size.width - ZONE_PAD) : originX + 720;
  const maxY = host ? host.y + Math.max(0, host.height - size.height - ZONE_PAD) : originY + 480;
  const overlaps = (x: number, y: number) =>
    occupied.some(
      (rect) =>
        x < rect.x + rect.width &&
        x + size.width > rect.x &&
        y < rect.y + rect.height &&
        y + size.height > rect.y,
    );
  let x = originX;
  let y = originY;
  const step = 36;
  for (let i = 0; i < 48 && overlaps(x, y); i += 1) {
    x += step;
    if (x > maxX) {
      x = originX;
      y = Math.min(y + step, maxY);
    }
  }
  return snapPoint(x, y);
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

export type IssueOpenTarget = {
  tab: "canvas" | "assets";
  focusIds: string[];
  selectedId: string | null;
};

export function issueOpenTarget(issue: {
  code?: string;
  path?: string | null;
}): IssueOpenTarget | null {
  const path = String(issue.path ?? "").trim();
  if (!path) return null;
  if (issue.code === "UNKNOWN_DATA_ELEMENT" || issue.code === "UNKNOWN_ASSET_ELEMENT") {
    return { tab: "assets", focusIds: [], selectedId: path };
  }
  return { tab: "canvas", focusIds: [path], selectedId: null };
}

export function issuesBySubject(
  issues: Array<{ level: string; path?: string | null; code?: string; message?: string }>,
): Map<string, IssueMark> {
  const byId = new Map<string, IssueMark>();
  for (const issue of issues) {
    const id = String(issue.path ?? "").trim();
    if (!id) continue;
    const prev = byId.get(id);
    const nextRank = issue.level === "error" ? 2 : 1;
    const prevRank = prev?.level === "error" ? 2 : prev ? 1 : 0;
    byId.set(id, {
      count: (prev?.count ?? 0) + 1,
      level: nextRank >= prevRank ? issue.level : prev!.level,
    });
  }
  return byId;
}

export function parseAffectedIds(raw: string): string[] {
  try {
    const value = JSON.parse(raw) as unknown;
    return Array.isArray(value) ? value.map(String) : [];
  } catch {
    return [];
  }
}

export function affectedIdsForRecord(
  row: Record<string, unknown>,
  catalog: { threats: Array<Record<string, unknown>>; findings?: Array<Record<string, unknown>> },
): string[] {
  const direct = parseAffectedIds(String(row.affected_element_ids_json ?? "[]"));
  if (direct.length > 0) return direct;
  let threatId = String(row.threat_id ?? "");
  if (!threatId) {
    const findingId = String(row.finding_id ?? "");
    const finding = (catalog.findings ?? []).find((item) => String(item.id) === findingId);
    threatId = String(finding?.threat_id ?? "");
  }
  if (!threatId) return [];
  const threat = catalog.threats.find((item) => String(item.id) === threatId);
  return threat ? parseAffectedIds(String(threat.affected_element_ids_json ?? "[]")) : [];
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

export type WorkspaceJump = "candidates" | "threats" | "scenarios" | "risks" | "controls" | "requirements" | "findings" | "remediation";

export type LinkedRecord = {
  kind: "candidate" | "threat" | "scenario" | "risk" | "control" | "requirement" | "finding" | "remediation";
  id: string;
  title: string;
  status?: string;
  severity?: string;
  tab: WorkspaceJump;
};

export type WorkCatalog = {
  threats?: Array<Record<string, unknown>>;
  scenarios: Array<Record<string, unknown>>;
  risks: Array<Record<string, unknown>>;
  controls: Array<Record<string, unknown>>;
  requirements?: Array<Record<string, unknown>>;
  findings?: Array<Record<string, unknown>>;
  remediations?: Array<Record<string, unknown>>;
};

export function acceptedThreatForCandidate(
  candidateId: string,
  threats: Array<Record<string, unknown>>,
): Record<string, unknown> | undefined {
  return threats.find((row) => String(row.candidate_id ?? "") === candidateId);
}

export function scenarioTitleForRisk(
  risk: { scenario_id?: unknown },
  scenarios: Array<Record<string, unknown>>,
): string | null {
  const id = String(risk.scenario_id ?? "").trim();
  if (!id) return null;
  const row = scenarios.find((item) => String(item.id ?? "") === id);
  if (!row) return "missing";
  const title = String(row.title ?? "").trim();
  return title || "missing";
}

export function workChainForThreat(threatId: string, catalog: WorkCatalog): LinkedRecord[] {
  const scenarioHits = catalog.scenarios.filter((row) => String(row.threat_id ?? "") === threatId);
  const riskHits = catalog.risks.filter((row) => String(row.threat_id ?? "") === threatId);
  const controlHits = catalog.controls.filter((row) => String(row.threat_id ?? "") === threatId);
  const requirementHits = (catalog.requirements ?? []).filter(
    (row) => String(row.threat_id ?? "") === threatId,
  );
  const findingHits = (catalog.findings ?? []).filter((row) => String(row.threat_id ?? "") === threatId);
  const findingIds = new Set(findingHits.map((row) => String(row.id)));
  const remediationHits = (catalog.remediations ?? []).filter((row) => findingIds.has(String(row.finding_id ?? "")));
  return [
    ...scenarioHits.map((row) => ({
      kind: "scenario" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      tab: "scenarios" as const,
    })),
    ...riskHits.map((row) => ({
      kind: "risk" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      status: String(row.status ?? ""),
      severity: String(row.level ?? ""),
      tab: "risks" as const,
    })),
    ...requirementHits.map((row) => ({
      kind: "requirement" as const,
      id: String(row.id),
      title: String(row.code ? `${row.code} ${row.title ?? ""}`.trim() : (row.title ?? row.id)),
      status: String(row.status ?? ""),
      tab: "requirements" as const,
    })),
    ...controlHits.map((row) => ({
      kind: "control" as const,
      id: String(row.id),
      title: String(row.control_id ?? row.id),
      status: String(row.status ?? ""),
      tab: "controls" as const,
    })),
    ...findingHits.map((row) => ({
      kind: "finding" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      status: String(row.status ?? ""),
      severity: String(row.severity ?? ""),
      tab: "findings" as const,
    })),
    ...remediationHits.map((row) => ({
      kind: "remediation" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      status: String(row.status ?? ""),
      tab: "remediation" as const,
    })),
  ];
}

export function evidenceForRelated(
  relatedType: string,
  relatedId: string,
  evidence: Array<Record<string, unknown>>,
): Array<{ id: string; title: string; body: string }> {
  return evidence
    .filter(
      (row) => String(row.related_type ?? "") === relatedType && String(row.related_id ?? "") === relatedId,
    )
    .map((row) => ({
      id: String(row.id ?? ""),
      title: String(row.title ?? row.id ?? ""),
      body: String(row.body ?? ""),
    }));
}

export type DomainCatalog = {
  candidates: Array<{
    id: string;
    title: string;
    status: string;
    severity: string;
    affected_element_ids_json: string;
    explanation_json?: string;
  }>;
  threats: Array<Record<string, unknown>>;
  scenarios: Array<Record<string, unknown>>;
  risks: Array<Record<string, unknown>>;
  controls: Array<Record<string, unknown>>;
};

export const STRIDE_CATEGORIES = [
  { id: "spoofing", letter: "S", label: "Spoofing" },
  { id: "tampering", letter: "T", label: "Tampering" },
  { id: "repudiation", letter: "R", label: "Repudiation" },
  { id: "information-disclosure", letter: "I", label: "Information disclosure" },
  { id: "denial-of-service", letter: "D", label: "Denial of service" },
  { id: "elevation-of-privilege", letter: "E", label: "Elevation of privilege" },
] as const;

export type StrideBucket = {
  id: string;
  letter: string;
  label: string;
  count: number;
  record?: LinkedRecord;
};

const STRIDE_ALIASES: Record<string, string> = {
  spoofing: "spoofing",
  tampering: "tampering",
  repudiation: "repudiation",
  "information-disclosure": "information-disclosure",
  "information disclosure": "information-disclosure",
  "info-disclosure": "information-disclosure",
  "denial-of-service": "denial-of-service",
  "denial of service": "denial-of-service",
  dos: "denial-of-service",
  "elevation-of-privilege": "elevation-of-privilege",
  "elevation of privilege": "elevation-of-privilege",
  eop: "elevation-of-privilege",
};

const INACTIVE_STRIDE = new Set(["closed", "rejected", "suppressed", "discarded", "mitigated", "accepted"]);

function normalizeStride(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const key = raw.trim().toLowerCase().replaceAll("_", "-");
  return STRIDE_ALIASES[key] ?? null;
}

function strideOfCandidate(row: DomainCatalog["candidates"][number]): string | null {
  try {
    const parsed = JSON.parse(row.explanation_json ?? "{}") as { stride?: unknown };
    return normalizeStride(parsed.stride);
  } catch {
    return null;
  }
}

export function strideCoverage(subjectId: string, catalog: DomainCatalog): StrideBucket[] {
  const hits: Array<{ category: string; record: LinkedRecord }> = [];
  for (const row of catalog.candidates) {
    if (INACTIVE_STRIDE.has(row.status)) continue;
    if (!parseAffectedIds(row.affected_element_ids_json).includes(subjectId)) continue;
    const category = strideOfCandidate(row);
    if (!category) continue;
    hits.push({
      category,
      record: {
        kind: "candidate",
        id: row.id,
        title: row.title,
        status: row.status,
        severity: row.severity,
        tab: "candidates",
      },
    });
  }
  for (const row of catalog.threats) {
    const status = String(row.status ?? "");
    if (INACTIVE_STRIDE.has(status)) continue;
    if (!parseAffectedIds(String(row.affected_element_ids_json ?? "[]")).includes(subjectId)) continue;
    const category = normalizeStride(row.stride);
    if (!category) continue;
    hits.push({
      category,
      record: {
        kind: "threat",
        id: String(row.id),
        title: String(row.title ?? row.id),
        status,
        severity: String(row.severity ?? ""),
        tab: "threats",
      },
    });
  }
  return STRIDE_CATEGORIES.map((category) => {
    const matching = hits.filter((hit) => hit.category === category.id);
    const record = matching.find((hit) => hit.record.kind === "threat")?.record ?? matching[0]?.record;
    return { id: category.id, letter: category.letter, label: category.label, count: matching.length, record };
  });
}

const STRIDE_SUBJECTS = new Set([
  "process",
  "api_endpoint",
  "application",
  "service",
  "microservice",
  "data_store",
  "queue",
]);

export type StrideStep = { id: string; uncovered: string[] };

export function strideWalk(
  elements: Array<{ id: string; type: string; position_x?: number }>,
  catalog: DomainCatalog,
): StrideStep[] {
  return elements
    .filter((el) => STRIDE_SUBJECTS.has(el.type))
    .sort((a, b) => (a.position_x ?? 0) - (b.position_x ?? 0) || a.id.localeCompare(b.id))
    .map((el) => ({
      id: el.id,
      uncovered: strideCoverage(el.id, catalog)
        .filter((bucket) => bucket.count === 0)
        .map((bucket) => bucket.id),
    }));
}

export function nextStrideStep(currentId: string | null, walk: StrideStep[]): StrideStep | null {
  if (walk.length === 0) return null;
  const gapped = walk.filter((step) => step.uncovered.length > 0);
  const queue = gapped.length > 0 ? gapped : walk;
  const idx = queue.findIndex((step) => step.id === currentId);
  return queue[(idx + 1) % queue.length] ?? queue[0] ?? null;
}

const STRIDE_PROMPTS: Record<string, string> = {
  spoofing: "Who can pretend to be this caller? Check authentication on inbound flows.",
  tampering: "What can an inbound caller rewrite? Check stores and mass assignment.",
  repudiation: "Would you know who did this? Check audit logging.",
  "information-disclosure": "What leaves this trust zone in cleartext? Check encryption on crossing flows and whether the store is a public store.",
  "denial-of-service": "What happens if this entry is flooded? Check rate limiting.",
  "elevation-of-privilege": "What extra authority does this workload have? Check the privileged flag.",
};

export function stridePrompt(categoryId: string): string {
  return STRIDE_PROMPTS[categoryId] ?? "No finding yet. Analyze after you set the rule flags.";
}

export function linkedRecordsFor(subjectId: string, catalog: DomainCatalog): LinkedRecord[] {
  const candidateHits = catalog.candidates.filter((row) => parseAffectedIds(row.affected_element_ids_json).includes(subjectId));
  const threatHits = catalog.threats.filter((row) =>
    parseAffectedIds(String(row.affected_element_ids_json ?? "[]")).includes(subjectId),
  );
  const threatIds = new Set(threatHits.map((row) => String(row.id)));
  const scenarioHits = catalog.scenarios.filter((row) => threatIds.has(String(row.threat_id ?? "")));
  const riskHits = catalog.risks.filter((row) => threatIds.has(String(row.threat_id ?? "")));
  const controlHits = catalog.controls.filter((row) => threatIds.has(String(row.threat_id ?? "")));
  return [
    ...candidateHits.map((row) => ({
      kind: "candidate" as const,
      id: row.id,
      title: row.title,
      status: row.status,
      severity: row.severity,
      tab: "candidates" as const,
    })),
    ...threatHits.map((row) => ({
      kind: "threat" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      status: String(row.status ?? ""),
      severity: String(row.severity ?? ""),
      tab: "threats" as const,
    })),
    ...scenarioHits.map((row) => ({
      kind: "scenario" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      tab: "scenarios" as const,
    })),
    ...riskHits.map((row) => ({
      kind: "risk" as const,
      id: String(row.id),
      title: String(row.title ?? row.id),
      status: String(row.status ?? ""),
      severity: String(row.level ?? ""),
      tab: "risks" as const,
    })),
    ...controlHits.map((row) => ({
      kind: "control" as const,
      id: String(row.id),
      title: String(row.control_id ?? row.id),
      status: String(row.status ?? ""),
      tab: "controls" as const,
    })),
  ];
}

export function riskHeatByElement(
  threats: Array<{ id: string; affected_element_ids_json?: unknown }>,
  risks: Array<{ threat_id?: unknown; level?: unknown; status?: unknown }>,
): Map<string, OverlayMark> {
  const heat = new Map<string, OverlayMark>();
  for (const threat of threats) {
    const related = risks.filter((risk) => String(risk.threat_id ?? "") === threat.id && risk.status !== "closed");
    if (related.length === 0) continue;
    // The band travels on the risk row, so the active DREAD ladder is read correctly instead of
    // being re-measured against a fixed score scale here.
    const severity = related
      .map((risk) => String(risk.level ?? ""))
      .reduce((worst, level) => ((SEVERITY_RANK[level] ?? 0) > (SEVERITY_RANK[worst] ?? -1) ? level : worst), "");
    for (const id of parseAffectedIds(String(threat.affected_element_ids_json ?? "[]"))) {
      const prev = heat.get(id);
      const nextRank = SEVERITY_RANK[severity] ?? 0;
      const prevRank = SEVERITY_RANK[prev?.severity ?? ""] ?? -1;
      heat.set(id, {
        count: (prev?.count ?? 0) + related.length,
        severity: nextRank >= prevRank ? severity : prev!.severity,
      });
    }
  }
  return heat;
}

export function stampDefaults(type: string): string {
  if (type === "api_endpoint") {
    return JSON.stringify({
      internet_exposed: true,
      authentication: { required: false },
      authorization: { required: true },
      mass_assignment: false,
      audit_logging: false,
      rate_limiting: false,
    });
  }
  if (type === "application") {
    return JSON.stringify({
      internet_exposed: true,
      csrf_protection: true,
      secure_cookies: true,
      audit_logging: false,
      rate_limiting: false,
    });
  }
  if (type === "microservice") {
    return JSON.stringify({
      privileged: false,
      host_network: false,
      audit_logging: false,
      rate_limiting: false,
      mtls: true,
    });
  }
  if (type === "data_store") {
    return JSON.stringify({ public: false, encryption: { at_rest: false } });
  }
  if (type === "queue") {
    return JSON.stringify({ internet_exposed: false, authentication: { required: false } });
  }
  if (type === "process" || type === "service") {
    return JSON.stringify({
      authentication: { required: false },
      audit_logging: false,
      rate_limiting: false,
      privileged: false,
      host_network: false,
      mass_assignment: false,
    });
  }
  return "{}";
}

export type RuleFlag = { path: string[]; label: string; fallback?: boolean };

export function ruleFlagsFor(type: string): RuleFlag[] {
  if (type === "text") return [];
  const flags: RuleFlag[] = [
    { path: ["internet_exposed"], label: "Internet exposed" },
    { path: ["authentication", "required"], label: "Authentication required" },
  ];
  if (type !== "external_entity" && type !== "data_store" && type !== "queue") {
    flags.push(
      { path: ["audit_logging"], label: "Audit logging" },
      { path: ["rate_limiting"], label: "Rate limiting" },
    );
  }
  if (type === "data_store") {
    flags.push(
      { path: ["public"], label: "Public store" },
      { path: ["encryption", "at_rest"], label: "Encryption at rest" },
    );
  }
  if (type === "microservice" || type === "service" || type === "process") {
    flags.push(
      { path: ["privileged"], label: "Privileged workload" },
      { path: ["host_network"], label: "Host network" },
      { path: ["run_as_root"], label: "Runs as root" },
      { path: ["readonly_rootfs"], label: "Read-only root filesystem", fallback: true },
      { path: ["network_policy"], label: "Network policy", fallback: true },
      { path: ["image_pinned"], label: "Image pinned by digest", fallback: true },
    );
  }
  if (type === "application") {
    flags.push(
      { path: ["csrf_protection"], label: "CSRF protection", fallback: true },
      { path: ["secure_cookies"], label: "Secure cookies", fallback: true },
    );
  }
  if (type === "api_endpoint" || type === "process" || type === "service" || type === "application") {
    flags.push(
      { path: ["authorization", "required"], label: "Authorization required", fallback: true },
      // Endpoint-level authorization is not object-level authorization, and the two fail
      // differently, so each is recorded on its own.
      { path: ["authorization", "object_level"], label: "Object-level ownership check" },
      { path: ["authorization", "function_level"], label: "Function-level (role) check" },
      // A component that serves more than one tenant is the case `docs/03` calls out as its own
      // reason to model again.
      { path: ["tenancy", "multi_tenant"], label: "Serves multiple tenants" },
    );
  }
  if (type === "microservice" || type === "service") {
    flags.push({ path: ["mtls"], label: "mTLS", fallback: true });
  }
  if (type === "api_endpoint" || type === "process" || type === "service") {
    flags.push({ path: ["mass_assignment"], label: "Mass assignment" });
  }
  if (
    type === "api_endpoint" ||
    type === "process" ||
    type === "service" ||
    type === "application"
  ) {
    flags.push(
      { path: ["response_filtering"], label: "Response filtering", fallback: true },
      { path: ["request_size_limit"], label: "Request size limit", fallback: true },
      { path: ["fetches_user_url"], label: "Fetches user-supplied URL" },
      { path: ["url_allowlist"], label: "URL allowlist", fallback: true },
      { path: ["third_party_api"], label: "Consumes third-party API" },
      { path: ["response_validation"], label: "Validates third-party response", fallback: true },
      { path: ["debug_errors"], label: "Debug errors returned" },
      { path: ["cors_wildcard"], label: "Wildcard CORS" },
      { path: ["deprecated"], label: "Deprecated version" },
    );
  }
  return flags;
}

export function unionRuleFlags(types: string[]): RuleFlag[] {
  const seen = new Set<string>();
  const out: RuleFlag[] = [];
  for (const type of types) {
    for (const flag of ruleFlagsFor(type)) {
      const key = flag.path.join(".");
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(flag);
    }
  }
  return out;
}

const LAYOUT_X = [48, 280, 520];
const LAYOUT_Y = 88;
const LAYOUT_ROW = 108;
const LAYOUT_SIZE = { width: 180, height: 72 };
const LAYOUT_PAD = 36;

function columnFor(type: string): number {
  if (type === "external_entity") return 0;
  if (type === "data_store" || type === "queue") return 2;
  return 1;
}

export function layoutGraph(
  elements: Array<{ id: string; type: string; width?: number; height?: number }>,
  boundaries: Array<{ id: string; parent_id?: string | null }>,
  memberships: Membership[],
): {
  elements: Array<{ id: string; x: number; y: number }>;
  boundaries: Array<{ id: string; x: number; y: number; width: number; height: number }>;
} {
  const rows = [0, 0, 0];
  const placed = elements.filter((el) => isFlowStamp(el.type)).map((el) => {
    const col = columnFor(el.type);
    const x = LAYOUT_X[col] ?? LAYOUT_X[1];
    const y = LAYOUT_Y + rows[col] * LAYOUT_ROW;
    rows[col] += 1;
    return {
      id: el.id,
      x,
      y,
      width: el.width ?? LAYOUT_SIZE.width,
      height: el.height ?? LAYOUT_SIZE.height,
    };
  });
  const byId = new Map(placed.map((el) => [el.id, el]));
  type Box = { id: string; x: number; y: number; width: number; height: number };
  const wrap = (rects: Array<{ x: number; y: number; width: number; height: number }>, pad: number) => {
    if (rects.length === 0) {
      return { x: LAYOUT_X[1] - LAYOUT_PAD, y: LAYOUT_Y - LAYOUT_PAD, width: 480, height: 280 };
    }
    const left = Math.min(...rects.map((rect) => rect.x)) - pad;
    const top = Math.min(...rects.map((rect) => rect.y)) - pad;
    const right = Math.max(...rects.map((rect) => rect.x + rect.width)) + pad;
    const bottom = Math.max(...rects.map((rect) => rect.y + rect.height)) + pad;
    return { x: left, y: top, width: right - left, height: bottom - top };
  };
  const memo = new Map<string, Box>();
  const visiting = new Set<string>();
  const layoutBoundary = (id: string): Box => {
    const cached = memo.get(id);
    if (cached) return cached;
    if (visiting.has(id)) {
      const fallback = { id, ...wrap([], LAYOUT_PAD) };
      memo.set(id, fallback);
      return fallback;
    }
    visiting.add(id);
    const children = boundaries.filter((boundary) => boundary.parent_id === id);
    const childRects = children.map((child) => layoutBoundary(child.id));
    const members = memberships
      .filter((m) => m.boundary_id === id)
      .map((m) => byId.get(m.element_id))
      .filter((el): el is (typeof placed)[number] => Boolean(el));
    const box = { id, ...wrap([...members, ...childRects], LAYOUT_PAD) };
    memo.set(id, box);
    visiting.delete(id);
    return box;
  };
  const laidBoundaries = boundaries.map((boundary) => layoutBoundary(boundary.id));
  return {
    elements: placed.map(({ id, x, y }) => ({ id, x, y })),
    boundaries: laidBoundaries,
  };
}

export function draftFlow(sourceId: string, targetId: string, sourceType?: string, targetType?: string) {
  const protocol = protocolFor(sourceType, targetType);
  return {
    source_id: sourceId,
    target_id: targetId,
    protocol,
    authentication_json: '{"required":false}',
    encryption_json: '{"enabled":true}',
  };
}

export function clickConnect(
  pendingSource: string | null,
  clickedId: string,
  kinds: Record<string, string>,
): { pending: string | null; flow?: ReturnType<typeof draftFlow> } {
  if (!clickedId) return { pending: pendingSource };
  if (!isFlowStamp(kinds[clickedId])) return { pending: pendingSource };
  if (!pendingSource || pendingSource === clickedId) return { pending: clickedId };
  if (!isFlowStamp(kinds[pendingSource])) return { pending: clickedId };
  return {
    pending: null,
    flow: draftFlow(pendingSource, clickedId, kinds[pendingSource], kinds[clickedId]),
  };
}

function protocolFor(sourceType?: string, targetType?: string): string {
  if (targetType === "data_store") return "SQL";
  if (targetType === "queue") return "AMQP";
  if (sourceType === "microservice" && targetType === "microservice") return "gRPC";
  return "HTTPS";
}

export type ModelingKitId = "sdl" | "web-api" | "cloud" | "microservice";

export type Stamp = { type: string; label: string };
export type ZoneStamp = { label: string; width: number; height: number; shape?: "box" | "line" };

const SHARED_STAMPS: Stamp[] = [{ type: "text", label: "Text" }];

export function sharedStamps(): Stamp[] {
  return SHARED_STAMPS;
}

export type ModelingKit = {
  id: ModelingKitId;
  label: string;
  method: string;
  packs: string[];
  stamps: Stamp[];
  zones: ZoneStamp[];
};

const KITS: Record<ModelingKitId, ModelingKit> = {
  sdl: {
    id: "sdl",
    label: "SDL",
    method: "Stamp actor, process, and store. Link restricted data in the inventory or on a flow. Wrap a trust boundary. Analyze, then walk STRIDE on each process.",
    packs: ["core", "stride", "attack"],
    stamps: [
      { type: "external_entity", label: "Actor" },
      { type: "process", label: "Process" },
      { type: "data_store", label: "Store" },
    ],
    zones: [
      { label: "Trust boundary", width: 480, height: 280 },
      { label: "Trust boundary", width: 520, height: 120, shape: "line" },
    ],
  },
  "web-api": {
    id: "web-api",
    label: "Web/API",
    method: "Internet to application and API to store. Mark exposure, authentication, authorization, CSRF, and cookie flags. Link restricted data on the component or the flow, then Analyze.",
    packs: ["core", "stride", "web", "api", "attack"],
    stamps: [
      { type: "external_entity", label: "Internet" },
      { type: "application", label: "Application" },
      { type: "api_endpoint", label: "API" },
      { type: "data_store", label: "Store" },
    ],
    zones: [{ label: "Production", width: 520, height: 280 }],
  },
  cloud: {
    id: "cloud",
    label: "Cloud",
    method: "Place workloads, stores, and queues inside VPC or Cluster. Flag encryption at rest, public data, privileged pods, and host network. Link restricted data, then Analyze.",
    packs: ["core", "stride", "cloud", "container", "attack"],
    stamps: [
      { type: "external_entity", label: "Internet" },
      { type: "api_endpoint", label: "API" },
      { type: "microservice", label: "Workload" },
      { type: "queue", label: "Queue" },
      { type: "data_store", label: "Store" },
    ],
    zones: [
      { label: "VPC", width: 640, height: 420 },
      { label: "Cluster", width: 420, height: 260 },
    ],
  },
  microservice: {
    id: "microservice",
    label: "Services",
    method: "Client to gateway to services and queues. Connect services with gRPC; unauthenticated mesh calls and missing mTLS become spoofing candidates. Link restricted data before Analyze.",
    packs: ["core", "stride", "api", "container", "microservice", "attack"],
    stamps: [
      { type: "external_entity", label: "Client" },
      { type: "api_endpoint", label: "Gateway" },
      { type: "microservice", label: "Service" },
      { type: "queue", label: "Queue" },
      { type: "data_store", label: "Store" },
    ],
    zones: [{ label: "Mesh", width: 560, height: 320 }],
  },
};

const KIT_ORDER: ModelingKitId[] = ["sdl", "web-api", "cloud", "microservice"];

export function kitOf(id: ModelingKitId): ModelingKit {
  return KITS[id];
}

export function nextKit(id: ModelingKitId): ModelingKitId {
  return KIT_ORDER[(KIT_ORDER.indexOf(id) + 1) % KIT_ORDER.length] ?? "web-api";
}

export function kits(): ModelingKit[] {
  return KIT_ORDER.map((id) => KITS[id]);
}

const PROFILE_ALIASES: Record<string, ModelingKitId> = {
  sdl: "sdl",
  "web-api": "web-api",
  web: "web-api",
  api: "web-api",
  cloud: "cloud",
  "cloud-native": "cloud",
  microservice: "microservice",
  services: "microservice",
  service: "microservice",
};

export function kitFromProfile(profile?: string | null): ModelingKitId {
  const key = String(profile ?? "")
    .trim()
    .toLowerCase();
  return PROFILE_ALIASES[key] ?? "web-api";
}

export function applyFlagToElements<T extends { id: string; properties_json: string }>(
  elements: T[],
  ids: string[],
  path: string[],
  value: boolean,
): T[] {
  const selected = new Set(ids);
  return elements.map((el) =>
    selected.has(el.id) ? { ...el, properties_json: writeFlag(el.properties_json, path, value) } : el,
  );
}

export function applyLayout<
  T extends {
    elements: Array<{ id: string; type: string; position_x: number; position_y: number; width: number; height: number }>;
    boundaries: Array<{
      id: string;
      parent_id?: string | null;
      position_x: number;
      position_y: number;
      width: number;
      height: number;
      properties_json?: string;
    }>;
    memberships: Membership[];
  },
>(arch: T): T {
  const laid = layoutGraph(
    arch.elements.map((el) => ({ id: el.id, type: el.type, width: el.width, height: el.height })),
    arch.boundaries.map((b) => ({ id: b.id, parent_id: b.parent_id })),
    arch.memberships,
  );
  const elPos = new Map(laid.elements.map((el) => [el.id, el]));
  const bPos = new Map(laid.boundaries.map((b) => [b.id, b]));
  return {
    ...arch,
    elements: arch.elements.map((el) => {
      const next = elPos.get(el.id);
      return next ? { ...el, position_x: next.x, position_y: next.y } : el;
    }),
    boundaries: arch.boundaries.map((boundary) => {
      const next = bPos.get(boundary.id);
      if (!next || isLineBoundary(boundary)) return boundary;
      return { ...boundary, position_x: next.x, position_y: next.y, width: next.width, height: next.height };
    }),
  };
}

export function removeByIds<
  T extends {
    elements: Array<{ id: string }>;
    flows: Array<{ id: string; source_id: string; target_id: string }>;
    boundaries: Array<{ id: string }>;
    memberships: Membership[];
  },
>(arch: T, ids: string[]): T {
  const drop = new Set(ids);
  const elements = arch.elements.filter((el) => !drop.has(el.id));
  const boundaries = arch.boundaries.filter((b) => !drop.has(b.id));
  const flows = arch.flows.filter((f) => !drop.has(f.id) && !drop.has(f.source_id) && !drop.has(f.target_id));
  const memberships = arch.memberships.filter((m) => !drop.has(m.element_id) && !drop.has(m.boundary_id));
  return { ...arch, elements, flows, boundaries, memberships };
}

export function isElementPair(sourceType?: string | null, targetType?: string | null): boolean {
  return sourceType === "element" && targetType === "element";
}

export type GraphNode = {
  id: string;
  type?: string;
  position: { x: number; y: number };
  data?: {
    label?: string;
    type?: string;
    shape?: "box" | "line";
    points?: FlowWaypoint[];
    show_label?: boolean;
  };
  style?: { width?: number | string; height?: number | string };
  measured?: { width?: number; height?: number };
  internals?: { positionAbsolute?: { x: number; y: number } };
};

export type GraphEdge = {
  id: string;
  source: string;
  target: string;
  sourceHandle?: string | null;
  targetHandle?: string | null;
  label?: unknown;
  data?: {
    protocol?: string;
    authentication_json?: string;
    encryption_json?: string;
    data_ids_json?: string;
    label_along?: FlowLabelAlong | null;
    waypoints?: FlowWaypoint[];
  };
};

export type ProjectedFlow = {
  id: string;
  source: string;
  target: string;
  sourceHandle?: string;
  targetHandle?: string;
  name?: string;
  protocol?: string;
  authentication_json: string;
  encryption_json: string;
  crosses: boolean;
  overlay?: OverlayMark;
  issue?: IssueMark;
  waypoints?: FlowWaypoint[];
  label_along?: FlowLabelAlong;
};

export const FLOW_HANDLE_SIDES = ["top", "right", "bottom", "left"] as const;
export type FlowHandleSide = (typeof FLOW_HANDLE_SIDES)[number];
export type ParsedFlowHandle = { side: FlowHandleSide; offset: number };

const FLOW_HANDLE_SIDE_SET = new Set<string>(FLOW_HANDLE_SIDES);

function isFlowHandleSide(value: string): value is FlowHandleSide {
  return FLOW_HANDLE_SIDE_SET.has(value);
}

export function parseFlowHandle(value: unknown): ParsedFlowHandle | undefined {
  if (typeof value !== "string") return undefined;
  const raw = value.startsWith("rail-") ? value.slice(5) : value;
  const [sideRaw, offsetRaw] = raw.split(":");
  if (!sideRaw || !isFlowHandleSide(sideRaw)) return undefined;
  if (offsetRaw === undefined || offsetRaw === "") return { side: sideRaw, offset: 0.5 };
  const offset = Number(offsetRaw);
  if (!Number.isFinite(offset)) return { side: sideRaw, offset: 0.5 };
  return { side: sideRaw, offset: clampUnit(offset) };
}

export function formatFlowHandle(handle: ParsedFlowHandle): string {
  const offset = Math.round(clampUnit(handle.offset) * 1000) / 1000;
  if (Math.abs(offset - 0.5) < 0.001) return handle.side;
  return `${handle.side}:${offset}`;
}

export function normalizeFlowHandle(value: unknown): string | undefined {
  const parsed = parseFlowHandle(value);
  return parsed ? formatFlowHandle(parsed) : undefined;
}

export function pointFromHandle(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  handle: ParsedFlowHandle,
): FlowWaypoint {
  const offset = clampUnit(handle.offset);
  switch (handle.side) {
    case "top":
      return { x: rect.x + offset * rect.width, y: rect.y };
    case "bottom":
      return { x: rect.x + offset * rect.width, y: rect.y + rect.height };
    case "left":
      return { x: rect.x, y: rect.y + offset * rect.height };
    case "right":
      return { x: rect.x + rect.width, y: rect.y + offset * rect.height };
  }
}

export function closestPointOnRect(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  x: number,
  y: number,
): ParsedFlowHandle & FlowWaypoint {
  const left = rect.x;
  const right = rect.x + rect.width;
  const top = rect.y;
  const bottom = rect.y + rect.height;
  const width = rect.width <= 0 ? 1 : rect.width;
  const height = rect.height <= 0 ? 1 : rect.height;
  const clampX = Math.max(left, Math.min(right, x));
  const clampY = Math.max(top, Math.min(bottom, y));
  const inside = x >= left && x <= right && y >= top && y <= bottom;

  const at = (side: FlowHandleSide, px: number, py: number): ParsedFlowHandle & FlowWaypoint => {
    const offset = side === "top" || side === "bottom" ? (px - left) / width : (py - top) / height;
    return { side, offset: clampUnit(offset), x: px, y: py };
  };

  if (inside) {
    const dTop = y - top;
    const dBottom = bottom - y;
    const dLeft = x - left;
    const dRight = right - x;
    const min = Math.min(dTop, dBottom, dLeft, dRight);
    if (min === dTop) return at("top", clampX, top);
    if (min === dRight) return at("right", right, clampY);
    if (min === dBottom) return at("bottom", clampX, bottom);
    return at("left", left, clampY);
  }

  const onLeft = clampX === left;
  const onRight = clampX === right;
  const onTop = clampY === top;
  const onBottom = clampY === bottom;
  if (onLeft && onRight && onTop && onBottom) return at("top", left, top);
  if (onLeft !== onRight && onTop === onBottom) {
    return onLeft ? at("left", left, clampY) : at("right", right, clampY);
  }
  if (onTop !== onBottom && onLeft === onRight) {
    return onTop ? at("top", clampX, top) : at("bottom", clampX, bottom);
  }
  // Corner: prefer the side the pointer overshot.
  if (x < left || x > right) {
    return x < left ? at("left", left, clampY) : at("right", right, clampY);
  }
  return y < top ? at("top", clampX, top) : at("bottom", clampX, bottom);
}

export function handleIdFromPoint(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  x: number,
  y: number,
): string {
  return formatFlowHandle(closestPointOnRect(rect, x, y));
}

export function snapHandleOnRect(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  x: number,
  y: number,
): string {
  return handleIdFromPoint(rect, x, y);
}

/** Prefer the pointer on the stamp edge; never keep XYFlow's rail/pin center id. */
export function attachmentHandle(
  rect: Pick<Rect, "x" | "y" | "width" | "height">,
  pointer: { x: number; y: number } | null | undefined,
  snappedHandle?: string | null,
): string | undefined {
  if (pointer) return handleIdFromPoint(rect, pointer.x, pointer.y);
  return normalizeFlowHandle(snappedHandle);
}

export function flowHandlesFromDrop(
  source: Pick<Rect, "x" | "y" | "width" | "height">,
  target: Pick<Rect, "x" | "y" | "width" | "height">,
  start: { x: number; y: number },
  end: { x: number; y: number },
): { sourceHandle: string; targetHandle: string } {
  return {
    sourceHandle: handleIdFromPoint(source, start.x, start.y),
    targetHandle: handleIdFromPoint(target, end.x, end.y),
  };
}

export function handlesFacingRects(
  source: Pick<Rect, "x" | "y" | "width" | "height">,
  target: Pick<Rect, "x" | "y" | "width" | "height">,
): { sourceHandle: string; targetHandle: string } {
  return flowHandlesFromDrop(source, target, centerOf(target), centerOf(source));
}

/** Fit once nodes are measured for a graph identity; skip empty sheets and refetches of the same graph. */
export function shouldFitCanvas(args: {
  graphKey: string;
  fittedKey: string;
  nodesInitialized: boolean;
  nodeCount: number;
}): boolean {
  return (
    args.graphKey.length > 0 &&
    args.nodesInitialized &&
    args.nodeCount > 0 &&
    args.graphKey !== args.fittedKey
  );
}

export function graphNodeRect(node: GraphNode): Rect {
  const isBoundary = node.type === "boundary";
  return {
    id: node.id,
    x: node.internals?.positionAbsolute?.x ?? node.position.x,
    y: node.internals?.positionAbsolute?.y ?? node.position.y,
    width: Number(
      node.measured?.width ?? node.style?.width ?? (isBoundary ? BOUNDARY_SIZE.width : ELEMENT_SIZE.width),
    ),
    height: Number(
      node.measured?.height ?? node.style?.height ?? (isBoundary ? BOUNDARY_SIZE.height : ELEMENT_SIZE.height),
    ),
  };
}

export function projectFlows(
  flows: Architecture["flows"],
  overlayMarks: Map<string, OverlayMark>,
  issueMarks: Map<string, IssueMark>,
): ProjectedFlow[] {
  return flows.map((flow) => {
    const properties = parseJsonObject(flow.properties_json);
    return {
      id: flow.id,
      source: flow.source_id,
      target: flow.target_id,
      sourceHandle: normalizeFlowHandle(properties.source_handle),
      targetHandle: normalizeFlowHandle(properties.target_handle),
      name: flow.name ?? undefined,
      protocol: flow.protocol ?? undefined,
      authentication_json: flow.authentication_json,
      encryption_json: flow.encryption_json,
      crosses: Boolean(properties.crosses_trust_boundary),
      overlay: overlayMarks.get(flow.id),
      issue: issueMarks.get(flow.id),
      waypoints: normalizeWaypoints(properties.waypoints),
      label_along: normalizeLabelAlong(properties.label_along),
    };
  });
}

export function architectureFromGraph(
  nextNodes: GraphNode[],
  nextEdges: GraphEdge[],
  current: Architecture,
  patch?: Partial<Architecture>,
): Architecture {
  const byId = new Map((patch?.elements ?? current.elements).map((e) => [e.id, e]));
  const elements = nextNodes
    .filter((n) => n.type === "element")
    .map((n) => {
      const prev = byId.get(n.id);
      const rect = graphNodeRect(n);
      const snapped = snapPoint(n.position.x, n.position.y);
      const size = snapPoint(rect.width, rect.height);
      return {
        id: n.id,
        type: String(n.data?.type ?? prev?.type ?? "process"),
        subtype: prev?.subtype,
        name: String(n.data?.label ?? prev?.name ?? n.id),
        description: prev?.description,
        position_x: snapped.x,
        position_y: snapped.y,
        width: Math.max(120, size.x),
        height: Math.max(56, size.y),
        tags_json: prev?.tags_json ?? "[]",
        properties_json: prev?.properties_json ?? "{}",
      };
    });
  const graphZones = nextNodes
    .filter((n) => n.type === "boundary")
    .map((n) => {
      const rect = graphNodeRect(n);
      const snapped = snapPoint(n.position.x, n.position.y);
      const prev = current.boundaries.find((b) => b.id === n.id);
      const shape = n.data?.shape ?? (isLineBoundary(prev) ? "line" : undefined);
      return {
        id: n.id,
        name: String(n.data?.label ?? ""),
        x: snapped.x,
        y: snapped.y,
        width: rect.width,
        height: rect.height,
        shape,
        points: n.data?.points,
        show_label: n.data?.show_label,
        properties_json: prev?.properties_json,
      };
    });
  const boundaries =
    graphZones.length > 0
      ? projectBoundaries(graphZones, current.boundaries)
      : (patch?.boundaries ?? projectBoundaries([], current.boundaries));
  const boundaryRects = boundaries.map((b) => ({
    id: b.id,
    x: b.position_x,
    y: b.position_y,
    width: b.width,
    height: b.height,
    shape: isLineBoundary(b) ? ("line" as const) : undefined,
  }));
  const memberships = membershipsFromGeometry(
    elements.map((el) => ({ id: el.id, x: el.position_x, y: el.position_y, width: el.width, height: el.height })),
    boundaryRects,
  );
  const linePolylines = boundaries
    .filter((b) => isLineBoundary(b))
    .map((b) =>
      linePointsToSheet(
        { x: b.position_x, y: b.position_y, width: b.width, height: b.height },
        normalizeLinePoints(parseJsonObject(b.properties_json ?? "{}").points),
      ),
    );
  const elementCenter = (id: string) => {
    const el = elements.find((item) => item.id === id);
    if (!el) return null;
    return { x: el.position_x + el.width / 2, y: el.position_y + el.height / 2 };
  };
  const markCrossing = (flow: Architecture["flows"][number]) => {
    const properties = parseJsonObject(flow.properties_json);
    const source = elementCenter(flow.source_id);
    const target = elementCenter(flow.target_id);
    const crossesLine =
      Boolean(source && target) && linePolylines.some((points) => polylineIntersectsSegment(points, source!, target!));
    properties.crosses_trust_boundary =
      flowCrossesTrustBoundary(flow.source_id, flow.target_id, memberships) || crossesLine;
    return { ...flow, properties_json: JSON.stringify(properties) };
  };
  const flows = (
    patch?.flows ??
    nextEdges.map((e) => {
      const prev = current.flows.find((f) => f.id === e.id);
      const data = e.data ?? {};
      const draft = draftFlow(e.source, e.target);
      const properties = parseJsonObject(prev?.properties_json ?? "{}");
      const sourceHandle =
        normalizeFlowHandle(e.sourceHandle) ?? normalizeFlowHandle(properties.source_handle);
      const targetHandle =
        normalizeFlowHandle(e.targetHandle) ?? normalizeFlowHandle(properties.target_handle);
      if (sourceHandle) properties.source_handle = sourceHandle;
      else delete properties.source_handle;
      if (targetHandle) properties.target_handle = targetHandle;
      else delete properties.target_handle;
      const waypoints =
        e.data?.waypoints !== undefined
          ? normalizeWaypoints(e.data.waypoints)
          : normalizeWaypoints(properties.waypoints);
      if (waypoints) properties.waypoints = waypoints;
      else delete properties.waypoints;
      // `null` from the label reset means "drop the position"; `undefined` means
      // "the edge did not touch it", so a hand-placed name survives inspector edits.
      const labelAlong =
        e.data?.label_along !== undefined
          ? normalizeLabelAlong(e.data.label_along)
          : normalizeLabelAlong(properties.label_along);
      if (labelAlong !== undefined) properties.label_along = labelAlong;
      else delete properties.label_along;
      // The edge label carries the flow name; the protocol travels in edge data.
      const label = typeof e.label === "string" ? e.label.trim() : "";
      return {
        id: e.id,
        source_id: e.source,
        target_id: e.target,
        name: label.length > 0 ? label : prev?.name,
        protocol: String(e.data?.protocol ?? prev?.protocol ?? draft.protocol),
        authentication_json: data.authentication_json ?? prev?.authentication_json ?? draft.authentication_json,
        encryption_json: data.encryption_json ?? prev?.encryption_json ?? draft.encryption_json,
        data_ids_json: data.data_ids_json ?? prev?.data_ids_json ?? "[]",
        properties_json: JSON.stringify(properties),
      };
    })
  ).map(markCrossing);
  return {
    ...current,
    ...patch,
    elements: patch?.elements ?? elements,
    flows,
    boundaries,
    memberships,
  };
}
