export type AttackStatus = "none" | "candidate" | "threat";

export function cellClass(status: AttackStatus): string {
  return `attack-cell attack-cell-${status}`;
}

export function filterAttackTechniques<
  T extends { key: string; name: string; item_kind?: string | null },
>(items: T[], query: string): T[] {
  const q = query.trim().toLowerCase();
  return items.filter((item) => {
    if (item.item_kind === "tactic") return false;
    if (!q) return item.item_kind === "technique" || item.item_kind === "subtechnique";
    return item.key.toLowerCase().includes(q) || item.name.toLowerCase().includes(q);
  });
}

export function navigatorDownloadName(modelName: string): string {
  const slug = modelName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
  return `${slug || "threat-model"}-attack-navigator.json`;
}


export function pathTechniqueSet(
  paths: Array<{ id: string; technique_keys: string[] }>,
  selectedId?: string | null,
): Set<string> {
  const list = selectedId ? paths.filter((p) => p.id === selectedId) : paths;
  const set = new Set<string>();
  for (const path of list) {
    for (const key of path.technique_keys) set.add(key);
  }
  return set;
}

export function cellClassWithPath(
  status: AttackStatus,
  techniqueKey: string,
  pathKeys: Set<string>,
): string {
  const base = cellClass(status);
  return pathKeys.has(techniqueKey) ? `${base} attack-cell-on-path` : base;
}
