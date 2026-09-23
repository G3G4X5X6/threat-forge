import { describe, expect, it } from "vitest";
import type { Architecture } from "../api";
import { cloneFragment, fragmentFromSelection } from "./clipboard";

function sample(): Architecture {
  return {
    elements: [
      {
        id: "internet",
        type: "external_entity",
        name: "Internet",
        position_x: 40,
        position_y: 80,
        width: 180,
        height: 72,
        tags_json: "[]",
        properties_json: "{}",
      },
      {
        id: "api",
        type: "process",
        name: "API",
        position_x: 280,
        position_y: 80,
        width: 180,
        height: 72,
        tags_json: "[]",
        properties_json: "{}",
      },
      {
        id: "orphan",
        type: "data_store",
        name: "Orphan",
        position_x: 520,
        position_y: 80,
        width: 180,
        height: 72,
        tags_json: "[]",
        properties_json: "{}",
      },
    ],
    flows: [
      {
        id: "flow-https",
        source_id: "internet",
        target_id: "api",
        name: "HTTPS",
        protocol: "HTTPS",
        authentication_json: "{}",
        encryption_json: "{}",
        properties_json:
          '{"source_handle":"right:0.25","target_handle":"left","waypoints":[{"x":240,"y":160}],"label_along":0.25}',
      },
    ],
    boundaries: [
      {
        id: "prod",
        name: "Production",
        position_x: 200,
        position_y: 20,
        width: 400,
        height: 240,
        properties_json: '{"shape":"box"}',
      },
      {
        id: "divider",
        name: "Divider",
        position_x: 40,
        position_y: 200,
        width: 400,
        height: 40,
        properties_json: '{"shape":"line","points":[{"x":0,"y":0.5},{"x":1,"y":0.5}]}',
      },
    ],
    memberships: [
      { boundary_id: "prod", element_id: "api" },
      { boundary_id: "prod", element_id: "orphan" },
    ],
  };
}

describe("canvas clipboard fragment", () => {
  it("includes the flow between two selected elements", () => {
    const fragment = fragmentFromSelection(sample(), ["internet", "api"]);
    expect(fragment?.elements.map((el) => el.id).sort()).toEqual(["api", "internet"]);
    expect(fragment?.flows.map((flow) => flow.id)).toEqual(["flow-https"]);
    expect(fragment?.boundaries).toEqual([]);
  });

  it("pulls in both endpoints when only a flow is selected", () => {
    const fragment = fragmentFromSelection(sample(), ["flow-https"]);
    expect(fragment?.elements.map((el) => el.id).sort()).toEqual(["api", "internet"]);
    expect(fragment?.flows.map((flow) => flow.id)).toEqual(["flow-https"]);
  });

  it("keeps memberships whose element and boundary are both copied", () => {
    const fragment = fragmentFromSelection(sample(), ["api", "prod"]);
    expect(fragment?.memberships).toEqual([{ boundary_id: "prod", element_id: "api" }]);
    expect(fragment?.elements.map((el) => el.id)).toEqual(["api"]);
    expect(fragment?.boundaries.map((b) => b.id)).toEqual(["prod"]);
  });
});

describe("canvas clipboard clone", () => {
  it("offsets by 20px, remaps ids, and leaves handles in place", () => {
    const ids = ["el-1", "el-2", "flow-1", "zone-1"];
    const fragment = fragmentFromSelection(sample(), ["internet", "api", "prod"])!;
    const { pasted, nextClipboard } = cloneFragment(fragment, 20, () => ids.shift() ?? "x");
    expect(pasted.elements.map((el) => el.id).sort()).toEqual(["el-1", "el-2"]);
    expect(pasted.elements.find((el) => el.name === "Internet")).toMatchObject({
      position_x: 60,
      position_y: 100,
    });
    expect(pasted.flows[0]).toMatchObject({
      id: "flow-1",
      source_id: expect.stringMatching(/^el-/),
      target_id: expect.stringMatching(/^el-/),
    });
    expect(pasted.flows[0]?.source_id).not.toBe(pasted.flows[0]?.target_id);
    expect(JSON.parse(pasted.flows[0]!.properties_json)).toMatchObject({
      source_handle: "right:0.25",
      target_handle: "left",
      waypoints: [{ x: 260, y: 180 }],
      // The label is anchored along the line, so a pasted flow keeps it as-is.
      label_along: 0.25,
    });
    expect(pasted.memberships[0]).toEqual({
      boundary_id: "zone-1",
      element_id: pasted.elements.find((el) => el.name === "API")!.id,
    });
    expect(nextClipboard.elements[0]?.position_x).toBe(pasted.elements[0]?.position_x);
    expect(sample().elements[0]?.id).toBe("internet");
  });

  it("offsets a line boundary position but keeps unit points", () => {
    const fragment = fragmentFromSelection(sample(), ["divider"])!;
    const { pasted } = cloneFragment(fragment, 20, () => "line-1");
    expect(pasted.boundaries[0]).toMatchObject({
      id: "line-1",
      position_x: 60,
      position_y: 220,
    });
    expect(JSON.parse(pasted.boundaries[0]!.properties_json ?? "{}")).toMatchObject({
      shape: "line",
      points: [
        { x: 0, y: 0.5 },
        { x: 1, y: 0.5 },
      ],
    });
  });

  it("keeps a label position on a flow that has no waypoints", () => {
    const base = sample();
    const fragment = fragmentFromSelection(
      {
        ...base,
        flows: [
          { ...base.flows[0]!, properties_json: '{"source_handle":"right","label_along":0.75}' },
        ],
      },
      ["internet", "api"],
    )!;
    const { pasted } = cloneFragment(fragment, 20, () => "flow-1");
    expect(JSON.parse(pasted.flows[0]!.properties_json)).toMatchObject({
      source_handle: "right",
      label_along: 0.75,
    });
  });

  it("drops a flow whose endpoint is missing after remap", () => {
    const broken = {
      elements: sample().elements.slice(0, 1),
      flows: sample().flows,
      boundaries: [],
      memberships: [],
    };
    const { pasted } = cloneFragment(broken, 20, () => "only");
    expect(pasted.flows).toEqual([]);
    expect(pasted.elements).toHaveLength(1);
  });
});
