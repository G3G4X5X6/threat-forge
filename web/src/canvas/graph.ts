export type Rect = {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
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

export type WorkspaceJump = "candidates" | "threats" | "scenarios" | "risks" | "controls";

export type LinkedRecord = {
  kind: "candidate" | "threat" | "scenario" | "risk" | "control";
  id: string;
  title: string;
  status?: string;
  severity?: string;
  tab: WorkspaceJump;
};

export type DomainCatalog = {
  candidates: Array<{
    id: string;
    title: string;
    status: string;
    severity: string;
    affected_element_ids_json: string;
  }>;
  threats: Array<Record<string, unknown>>;
  scenarios: Array<Record<string, unknown>>;
  risks: Array<Record<string, unknown>>;
  controls: Array<Record<string, unknown>>;
};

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
      severity: String(row.final_score ?? ""),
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

export function riskBand(score: number): string {
  if (score >= 20) return "critical";
  if (score >= 12) return "high";
  if (score >= 6) return "medium";
  return "low";
}

export function riskHeatByElement(
  threats: Array<{ id: string; affected_element_ids_json?: unknown }>,
  risks: Array<{ threat_id?: unknown; final_score?: unknown; status?: unknown }>,
): Map<string, OverlayMark> {
  const heat = new Map<string, OverlayMark>();
  for (const threat of threats) {
    const related = risks.filter((risk) => String(risk.threat_id ?? "") === threat.id && risk.status !== "closed");
    if (related.length === 0) continue;
    const score = Math.max(...related.map((risk) => Number(risk.final_score ?? 0)));
    const severity = riskBand(score);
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
      mass_assignment: false,
    });
  }
  if (type === "application") {
    return JSON.stringify({ internet_exposed: true, csrf_protection: true });
  }
  if (type === "microservice") {
    return JSON.stringify({ privileged: false });
  }
  if (type === "data_store") {
    return JSON.stringify({ public: false });
  }
  if (type === "process" || type === "service") {
    return JSON.stringify({ authentication: { required: false } });
  }
  return "{}";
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
  boundaries: Array<{ id: string }>,
  memberships: Membership[],
): {
  elements: Array<{ id: string; x: number; y: number }>;
  boundaries: Array<{ id: string; x: number; y: number; width: number; height: number }>;
} {
  const rows = [0, 0, 0];
  const placed = elements.map((el) => {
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
  const laidBoundaries = boundaries.map((boundary) => {
    const members = memberships
      .filter((m) => m.boundary_id === boundary.id)
      .map((m) => byId.get(m.element_id))
      .filter((el): el is (typeof placed)[number] => Boolean(el));
    if (members.length === 0) {
      return { id: boundary.id, x: LAYOUT_X[1] - LAYOUT_PAD, y: LAYOUT_Y - LAYOUT_PAD, width: 480, height: 280 };
    }
    const left = Math.min(...members.map((el) => el.x)) - LAYOUT_PAD;
    const top = Math.min(...members.map((el) => el.y)) - LAYOUT_PAD;
    const right = Math.max(...members.map((el) => el.x + el.width)) + LAYOUT_PAD;
    const bottom = Math.max(...members.map((el) => el.y + el.height)) + LAYOUT_PAD;
    return { id: boundary.id, x: left, y: top, width: right - left, height: bottom - top };
  });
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

function protocolFor(sourceType?: string, targetType?: string): string {
  if (targetType === "data_store") return "SQL";
  if (targetType === "queue") return "AMQP";
  if (sourceType === "microservice" && targetType === "microservice") return "gRPC";
  return "HTTPS";
}

export type ModelingKitId = "sdl" | "web-api" | "cloud" | "microservice";

export type Stamp = { type: string; label: string };
export type ZoneStamp = { label: string; width: number; height: number };

export type ModelingKit = {
  id: ModelingKitId;
  label: string;
  stamps: Stamp[];
  zones: ZoneStamp[];
};

const KITS: Record<ModelingKitId, ModelingKit> = {
  sdl: {
    id: "sdl",
    label: "SDL",
    stamps: [
      { type: "external_entity", label: "Actor" },
      { type: "process", label: "Process" },
      { type: "data_store", label: "Store" },
    ],
    zones: [{ label: "Trust boundary", width: 480, height: 280 }],
  },
  "web-api": {
    id: "web-api",
    label: "Web/API",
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
    boundaries: Array<{ id: string; position_x: number; position_y: number; width: number; height: number }>;
    memberships: Membership[];
  },
>(arch: T): T {
  const laid = layoutGraph(
    arch.elements.map((el) => ({ id: el.id, type: el.type, width: el.width, height: el.height })),
    arch.boundaries.map((b) => ({ id: b.id })),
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
      return next
        ? { ...boundary, position_x: next.x, position_y: next.y, width: next.width, height: next.height }
        : boundary;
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
