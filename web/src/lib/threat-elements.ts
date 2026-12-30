import { toggleElementId } from "./security-requirements";

export { toggleElementId };

export type ElementOption = { id: string; name: string };

/**
 * The architecture elements a new threat should start linked to: the elements currently
 * selected on the canvas, keeping only ids that are elements of this model's architecture
 * (flows and trust boundaries are not linkable), in canvas order and without duplicates.
 */
export function defaultElementSelection(
  canvasSelectionIds: readonly string[],
  elements: readonly ElementOption[],
): string[] {
  const known = new Set(elements.map((element) => element.id));
  const picked: string[] = [];
  for (const raw of canvasSelectionIds) {
    const id = raw.trim();
    if (!id || !known.has(id) || picked.includes(id)) continue;
    picked.push(id);
  }
  return picked;
}

/** Read a threat's stored affected_element_ids_json, dropping blanks and duplicates. */
export function threatElementIds(raw: unknown): string[] {
  let value: unknown = raw;
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(value)) return [];
  const ids: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") continue;
    const id = item.trim();
    if (id && !ids.includes(id)) ids.push(id);
  }
  return ids;
}

/** True when two element selections name the same ids, ignoring order. */
export function sameElementIds(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const set = new Set(b);
  return a.every((id) => set.has(id));
}

/**
 * The title a risk scored from a threat starts with: the threat's own title, unless the
 * analyst already typed a risk title, which is kept.
 */
export function riskTitleForThreat(currentTitle: string, threatTitle: string): string {
  return currentTitle.trim() ? currentTitle : threatTitle.trim();
}
