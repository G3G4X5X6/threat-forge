export type ConditionLine = { expr: string; actual: string };

export type CandidateExplain = {
  stride: string | null;
  ruleVersion: string | null;
  conditions: ConditionLine[];
  citations: string[];
};

const OPERATORS = ["==", "!=", ">=", "<=", ">", "<"] as const;

export function explainCandidate(raw: string): CandidateExplain | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const record = parsed as Record<string, unknown>;
  const context = record.context;
  const conditions = readConditions(record.conditions).map((expr) => ({
    expr,
    actual: actualValue(context, expr),
  }));
  return {
    stride: typeof record.stride === "string" ? record.stride : null,
    ruleVersion: typeof record.rule_version === "string" ? record.rule_version : null,
    conditions,
    citations: citations(context),
  };
}

function readConditions(value: unknown): string[] {
  if (!value || typeof value !== "object") return [];
  const all = (value as { all?: unknown }).all;
  if (!Array.isArray(all)) return [];
  return all
    .map((row) => (row && typeof row === "object" ? (row as { expr?: unknown }).expr : undefined))
    .filter((expr): expr is string => typeof expr === "string" && expr.trim().length > 0);
}

function actualValue(context: unknown, expr: string): string {
  const path = expressionPath(expr);
  if (!path) return "missing";
  const value = lookup(context, path);
  if (value === undefined) return "missing";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function expressionPath(expr: string): string {
  for (const op of OPERATORS) {
    const index = expr.indexOf(op);
    if (index > 0) return expr.slice(0, index).trim();
  }
  return expr.trim();
}

function lookup(root: unknown, path: string): unknown {
  let current = root;
  for (const part of path.split(".")) {
    if (!current || typeof current !== "object" || !(part in (current as Record<string, unknown>))) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function citations(context: unknown): string[] {
  if (!context || typeof context !== "object") return [];
  const record = context as Record<string, unknown>;
  const lines: string[] = [];
  const project = projectCitation(record.model);
  if (project) lines.push(project);
  for (const side of ["element", "source", "target"]) {
    const node = record[side];
    if (!node || typeof node !== "object") continue;
    const subject = node as Record<string, unknown>;
    lines.push(...namedRows(subject.data, "sensitivity"));
    lines.push(...namedRows(subject.assets, "classification"));
    lines.push(...boundaryRows(subject.boundaries));
    lines.push(...traversalRows(subject.traversal));
  }
  return [...new Set(lines)];
}

function traversalRows(value: unknown): string[] {
  if (!value || typeof value !== "object") return [];
  const nodes = (value as { nodes?: unknown }).nodes;
  if (!Array.isArray(nodes)) return [];
  return nodes.flatMap((row) => {
    if (!row || typeof row !== "object") return [];
    const node = row as Record<string, unknown>;
    const host = typeof node.name === "string" && node.name.trim() ? node.name.trim() : "";
    const prefix = host ? `${host} / ` : "";
    return [
      ...namedRows(node.data, "sensitivity").map((line) => `${prefix}${line}`),
      ...namedRows(node.assets, "classification").map((line) => `${prefix}${line}`),
      ...boundaryRows(node.boundaries).map((line) => (host ? `${host} / ${line}` : line)),
    ];
  });
}

export function recommendationLines(raw: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const lines: string[] = [];
  for (const item of parsed) {
    if (typeof item !== "string") continue;
    const text = item.trim();
    if (!text || lines.includes(text)) continue;
    lines.push(text);
  }
  return lines;
}

export type ThreatOrigin<T extends { id: string }> =
  | { kind: "candidate"; candidate: T }
  | { kind: "library"; libraryId: string | null }
  | { kind: "manual" }
  | { kind: "missing" }
  | { kind: "none" };

export function originForThreat<T extends { id: string }>(
  threat: {
    candidate_id?: string | null;
    generated_by?: string | null;
    library_id?: string | null;
  },
  candidates: T[],
): ThreatOrigin<T> {
  const id = typeof threat.candidate_id === "string" ? threat.candidate_id.trim() : "";
  if (id) {
    const candidate = candidates.find((row) => row.id === id);
    return candidate ? { kind: "candidate", candidate } : { kind: "missing" };
  }
  if (threat.generated_by === "library") {
    const libraryId =
      typeof threat.library_id === "string" && threat.library_id.trim() ? threat.library_id.trim() : null;
    return { kind: "library", libraryId };
  }
  if (threat.generated_by === "manual") {
    return { kind: "manual" };
  }
  return { kind: "none" };
}

function projectCitation(model: unknown): string | null {
  if (!model || typeof model !== "object") return null;
  const project = (model as { project?: unknown }).project;
  if (!project || typeof project !== "object") return null;
  const name = (project as { name?: unknown }).name;
  if (typeof name !== "string") return null;
  const trimmed = name.trim();
  return trimmed ? `project ${trimmed}` : null;
}

function namedRows(value: unknown, detailKey: string): string[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((row) => {
    if (!row || typeof row !== "object") return [];
    const item = row as Record<string, unknown>;
    const name = typeof item.name === "string" && item.name.trim() ? item.name.trim() : "";
    if (!name) return [];
    const detail = item[detailKey];
    if (typeof detail === "string" && detail.trim()) return [`${name} (${detail.trim()})`];
    return [name];
  });
}

function boundaryRows(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((row) => {
    if (!row || typeof row !== "object") return [];
    const name = (row as { name?: unknown }).name;
    return typeof name === "string" && name.trim() ? [`boundary ${name.trim()}`] : [];
  });
}
