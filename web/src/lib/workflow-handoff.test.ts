import { describe, expect, it } from "vitest";
import {
  canvasSelectionForModel,
  pruneMissingElementIds,
  threatIdForRisk,
} from "./threat-elements";
import { useUi } from "../store";

const elements = [
  { id: "internet", name: "Internet user" },
  { id: "api", name: "Public API" },
  { id: "db", name: "Orders database" },
];

describe("model-scoped canvas selection and deleted element pruning", () => {
  it("returns the remembered canvas selection only for the model it was made in", () => {
    expect(canvasSelectionForModel(["api", "db"], "model-a", "model-a")).toEqual(["api", "db"]);
    expect(canvasSelectionForModel(["api", "db"], "model-a", "model-b")).toEqual([]);
    expect(canvasSelectionForModel(["api"], null, "model-a")).toEqual([]);
  });

  it("remembers which model a canvas selection belongs to in the UI store", () => {
    useUi.getState().setCanvasSelectionIds(["api"], "model-a");
    const state = useUi.getState();
    expect(state.canvasSelectionModelId).toBe("model-a");
    expect(canvasSelectionForModel(state.canvasSelectionIds, state.canvasSelectionModelId, "model-b")).toEqual([]);
    useUi.getState().setCanvasSelectionIds([], "model-a");
    expect(useUi.getState().canvasSelectionIds).toEqual([]);
  });

  it("carries a one-shot control handoff for the Add control toolbar", () => {
    useUi.getState().setControlHandoff({ threatId: "threat-1" });
    expect(useUi.getState().controlHandoff).toEqual({ threatId: "threat-1" });
    useUi.getState().setControlHandoff(null);
    expect(useUi.getState().controlHandoff).toBeNull();
  });

  it("prunes element ids that are no longer in the model's architecture", () => {
    expect(pruneMissingElementIds(["api", "deleted-store", "db"], elements)).toEqual({
      kept: ["api", "db"],
      pruned: ["deleted-store"],
    });
    expect(pruneMissingElementIds(["api"], elements)).toEqual({ kept: ["api"], pruned: [] });
    expect(pruneMissingElementIds(["gone"], [])).toEqual({ kept: [], pruned: ["gone"] });
  });

  it("finds a risk's threat directly or through its scenario", () => {
    const scenarios = [{ id: "s1", threat_id: "t-scenario" }];
    expect(threatIdForRisk({ threat_id: "t-direct", scenario_id: "s1" }, scenarios)).toBe("t-direct");
    expect(threatIdForRisk({ threat_id: null, scenario_id: "s1" }, scenarios)).toBe("t-scenario");
    expect(threatIdForRisk({ threat_id: null, scenario_id: "missing" }, scenarios)).toBe("");
    expect(threatIdForRisk({}, scenarios)).toBe("");
  });
});
