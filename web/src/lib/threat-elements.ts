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

const NO_CANVAS_SELECTION: readonly string[] = [];

/**
 * The remembered canvas selection, but only for the model it was made in. Element ids from one
 * model mean nothing in another, so a selection remembered in a different model reads as empty.
 */
export function canvasSelectionForModel(
  canvasSelectionIds: readonly string[],
  canvasSelectionModelId: string | null,
  modelId: string,
): readonly string[] {
  return canvasSelectionModelId === modelId ? canvasSelectionIds : NO_CANVAS_SELECTION;
}

export type PrunedElements = {
  /** Ids that are still architecture elements of the model, in their stored order. */
  kept: string[];
  /** Ids that are no longer architecture elements of the model (deleted or from elsewhere). */
  pruned: string[];
};

/**
 * Split a threat's linked element ids into those that still exist in the model's architecture and
 * those that do not, so saving a threat whose linked element was deleted later does not send an
 * unknown id and get refused.
 */
export function pruneMissingElementIds(
  ids: readonly string[],
  elements: readonly ElementOption[],
): PrunedElements {
  const known = new Set(elements.map((element) => element.id));
  const kept: string[] = [];
  const pruned: string[] = [];
  for (const id of ids) {
    (known.has(id) ? kept : pruned).push(id);
  }
  return { kept, pruned };
}

/**
 * The threat a risk belongs to: its own threat_id, or, for a risk scored on a scenario without a
 * direct threat link, the threat that scenario belongs to. Empty when the risk has neither.
 */
export function threatIdForRisk(
  risk: Record<string, unknown>,
  scenarios: ReadonlyArray<Record<string, unknown>>,
): string {
  const direct = String(risk.threat_id ?? "").trim();
  if (direct) return direct;
  const scenarioId = String(risk.scenario_id ?? "").trim();
  if (!scenarioId) return "";
  const scenario = scenarios.find((row) => String(row.id ?? "") === scenarioId);
  return String(scenario?.threat_id ?? "").trim();
}
