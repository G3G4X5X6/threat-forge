import { describe, expect, it } from "vitest";
import { toWrite, type Architecture } from "../api";
import {
  applyBoundaryDelta,
  applyFlagToElements,
  applyLayout,
  draftFlow,
  flowCrossesTrustBoundary,
  isElementPair,
  issuesBySubject,
  kitOf,
  layoutGraph,
  linkedRecordsFor,
  membershipsFromGeometry,
  nestedParentId,
  overlayByElement,
  readFlag,
  removeByIds,
  riskHeatByElement,
  stampDefaults,
} from "./graph";

const production = { id: "prod", x: 220, y: 48, width: 520, height: 280 };
const internet = { id: "internet", x: 48, y: 140, width: 180, height: 72 };
const api = { id: "api", x: 280, y: 140, width: 180, height: 72 };
const db = { id: "db", x: 520, y: 140, width: 180, height: 72 };

describe("canvas architecture projection", () => {
  it("places an element in every trust boundary that contains its center", () => {
    expect(membershipsFromGeometry([internet, api, db], [production])).toEqual([
      { boundary_id: "prod", element_id: "api" },
      { boundary_id: "prod", element_id: "db" },
    ]);
  });

  it("nests a smaller boundary under the smallest containing parent", () => {
    const vpc = { id: "vpc", x: 200, y: 20, width: 600, height: 360 };
    const app = { id: "app", x: 260, y: 80, width: 280, height: 200 };
    expect(nestedParentId(app, [vpc, app])).toBe("vpc");
    expect(nestedParentId(vpc, [vpc, app])).toBeNull();
  });

  it("marks a flow as crossing when source and target do not share the same boundaries", () => {
    const memberships = membershipsFromGeometry([internet, api], [production]);
    expect(flowCrossesTrustBoundary("internet", "api", memberships)).toBe(true);
    expect(flowCrossesTrustBoundary("api", "db", membershipsFromGeometry([api, db], [production]))).toBe(
      false,
    );
  });

  it("moves members with a dragged trust boundary", () => {
    const memberships = [{ boundary_id: "prod", element_id: "api" }];
    expect(applyBoundaryDelta([{ id: "api", x: 280, y: 140 }], memberships, "prod", 12, -8)).toEqual([
      { id: "api", x: 292, y: 132 },
    ]);
  });

  it("overlays open candidates onto affected elements by highest severity", () => {
    const marks = overlayByElement([
      {
        status: "candidate",
        severity: "medium",
        affected_element_ids_json: '["api","flow-1"]',
      },
      {
        status: "accepted",
        severity: "high",
        affected_element_ids_json: '["api"]',
      },
      {
        status: "rejected",
        severity: "critical",
        affected_element_ids_json: '["api"]',
      },
    ]);
    expect(marks.get("api")).toEqual({ count: 2, severity: "high" });
    expect(marks.get("flow-1")).toEqual({ count: 1, severity: "medium" });
  });

  it("writes boundary memberships into the architecture payload", () => {
    const arch: Architecture = {
      elements: [
        {
          id: "api",
          type: "process",
          name: "API",
          position_x: 280,
          position_y: 140,
          width: 180,
          height: 72,
          tags_json: "[]",
          properties_json: "{}",
        },
      ],
      flows: [],
      boundaries: [
        {
          id: "prod",
          name: "Production",
          position_x: 220,
          position_y: 48,
          width: 520,
          height: 280,
        },
      ],
      memberships: [{ boundary_id: "prod", element_id: "api" }],
    };
    const write = toWrite(arch);
    expect(write.elements[0]?.boundary_ids).toEqual(["prod"]);
    expect(write.boundaries[0]?.member_ids).toEqual(["api"]);
  });

  it("links candidates, threats, scenarios, risks, and controls to an affected element", () => {
    const linked = linkedRecordsFor("api", {
      candidates: [
        {
          id: "c1",
          title: "Missing auth",
          status: "accepted",
          severity: "high",
          affected_element_ids_json: '["api"]',
        },
        {
          id: "c2",
          title: "Other",
          status: "candidate",
          severity: "low",
          affected_element_ids_json: '["db"]',
        },
      ],
      threats: [
        {
          id: "t1",
          title: "Missing auth",
          status: "open",
          severity: "high",
          affected_element_ids_json: '["api"]',
        },
      ],
      scenarios: [{ id: "s1", title: "Internet attacker", threat_id: "t1" }],
      risks: [{ id: "r1", title: "Account takeover", status: "open", final_score: 16, threat_id: "t1" }],
      controls: [{ id: "k1", control_id: "authn-required", status: "proposed", threat_id: "t1" }],
    });
    expect(linked.map((row) => row.kind)).toEqual(["candidate", "threat", "scenario", "risk", "control"]);
    expect(linked.find((row) => row.kind === "risk")?.title).toBe("Account takeover");
  });

  it("paints a risk heatmap from the highest final score on affected elements", () => {
    const heat = riskHeatByElement(
      [{ id: "t1", affected_element_ids_json: '["api"]' }],
      [{ threat_id: "t1", final_score: 16, status: "open" }],
    );
    expect(heat.get("api")).toEqual({ count: 1, severity: "high" });
  });

  it("stamps API and microservice nodes with rule-ready defaults", () => {
    expect(JSON.parse(stampDefaults("api_endpoint"))).toMatchObject({
      internet_exposed: true,
      authentication: { required: false },
      mass_assignment: false,
    });
    expect(JSON.parse(stampDefaults("microservice"))).toMatchObject({ privileged: false });
    expect(JSON.parse(stampDefaults("application"))).toMatchObject({
      internet_exposed: true,
      csrf_protection: true,
    });
  });

  it("arranges a DFD left-to-right and wraps trust boundaries around members", () => {
    const laid = layoutGraph(
      [
        { id: "internet", type: "external_entity" },
        { id: "api", type: "process" },
        { id: "db", type: "data_store" },
      ],
      [{ id: "prod" }],
      [{ boundary_id: "prod", element_id: "api" }, { boundary_id: "prod", element_id: "db" }],
    );
    const byId = Object.fromEntries(laid.elements.map((el) => [el.id, el]));
    expect(byId.internet.x).toBeLessThan(byId.api.x);
    expect(byId.api.x).toBeLessThan(byId.db.x);
    const prod = laid.boundaries[0];
    expect(prod).toBeDefined();
    expect(prod!.x).toBeLessThanOrEqual(byId.api.x);
    expect(prod!.x + prod!.width).toBeGreaterThanOrEqual(byId.db.x + 180);
  });

  it("drafts a one-way HTTPS flow with encryption on and authentication off", () => {
    expect(draftFlow("internet", "api")).toEqual({
      source_id: "internet",
      target_id: "api",
      protocol: "HTTPS",
      authentication_json: '{"required":false}',
      encryption_json: '{"enabled":true}',
    });
  });

  it("drafts protocol from component types for API, store, queue, and service meshes", () => {
    expect(draftFlow("api", "db", "api_endpoint", "data_store").protocol).toBe("SQL");
    expect(draftFlow("api", "events", "microservice", "queue").protocol).toBe("AMQP");
    expect(draftFlow("orders", "billing", "microservice", "microservice").protocol).toBe("gRPC");
    expect(draftFlow("internet", "edge", "external_entity", "api_endpoint").protocol).toBe("HTTPS");
  });

  it("exposes SDL, Web/API, Cloud, and Services stamp kits", () => {
    expect(kitOf("sdl").stamps.map((stamp) => stamp.type)).toEqual(["external_entity", "process", "data_store"]);
    expect(kitOf("web-api").stamps.map((stamp) => stamp.type)).toContain("api_endpoint");
    expect(kitOf("cloud").zones.map((zone) => zone.label)).toEqual(["VPC", "Cluster"]);
    expect(kitOf("microservice").stamps.map((stamp) => stamp.type)).toContain("microservice");
  });

  it("applies a rule flag across selected components", () => {
    const next = applyFlagToElements(
      [
        { id: "a", properties_json: "{}" },
        { id: "b", properties_json: "{}" },
        { id: "c", properties_json: "{}" },
      ],
      ["a", "c"],
      ["authentication", "required"],
      true,
    );
    expect(readFlag(next[0]!.properties_json, ["authentication", "required"])).toBe(true);
    expect(readFlag(next[1]!.properties_json, ["authentication", "required"])).toBe(false);
    expect(readFlag(next[2]!.properties_json, ["authentication", "required"])).toBe(true);
  });

  it("applies DFD layout onto architecture positions without dropping identities", () => {
    const next = applyLayout({
      elements: [
        { id: "internet", type: "external_entity", position_x: 900, position_y: 10, width: 180, height: 72 },
        { id: "api", type: "process", position_x: 0, position_y: 400, width: 180, height: 72 },
        { id: "db", type: "data_store", position_x: 20, position_y: 20, width: 180, height: 72 },
      ],
      boundaries: [{ id: "prod", position_x: 0, position_y: 0, width: 100, height: 100 }],
      memberships: [
        { boundary_id: "prod", element_id: "api" },
        { boundary_id: "prod", element_id: "db" },
      ],
    });
    expect(next.elements.map((el) => el.id)).toEqual(["internet", "api", "db"]);
    const byId = Object.fromEntries(next.elements.map((el) => [el.id, el]));
    expect(byId.internet!.position_x).toBeLessThan(byId.api!.position_x);
    expect(byId.api!.position_x).toBeLessThan(byId.db!.position_x);
    expect(next.boundaries[0]!.width).toBeGreaterThan(100);
  });

  it("arranges an unzoned DFD with internals inside and the internet outside", () => {
    const next = applyLayout({
      elements: [
        { id: "internet", type: "external_entity", position_x: 48, position_y: 140, width: 180, height: 72 },
        { id: "api", type: "process", position_x: 280, position_y: 140, width: 180, height: 72 },
        { id: "db", type: "data_store", position_x: 520, position_y: 140, width: 180, height: 72 },
      ],
      boundaries: [{ id: "prod", position_x: 40, position_y: 40, width: 520, height: 320 }],
      memberships: [],
    });
    const byId = Object.fromEntries(next.elements.map((el) => [el.id, el]));
    const prod = next.boundaries[0]!;
    expect(byId.internet!.position_x).toBeLessThan(prod.position_x);
    expect(prod.position_x).toBeLessThanOrEqual(byId.api!.position_x);
    expect(prod.position_x + prod.width).toBeGreaterThanOrEqual(byId.db!.position_x + 180);
  });

  it("removes selected elements, incident flows, and memberships together", () => {
    const next = removeByIds(
      {
        elements: [{ id: "api" }, { id: "db" }],
        flows: [
          { id: "f1", source_id: "api", target_id: "db" },
          { id: "f2", source_id: "db", target_id: "api" },
        ],
        boundaries: [{ id: "prod" }],
        memberships: [
          { boundary_id: "prod", element_id: "api" },
          { boundary_id: "prod", element_id: "db" },
        ],
      },
      ["api", "f2"],
    );
    expect(next.elements.map((el) => el.id)).toEqual(["db"]);
    expect(next.flows).toEqual([]);
    expect(next.memberships).toEqual([{ boundary_id: "prod", element_id: "db" }]);
    expect(next.boundaries.map((b) => b.id)).toEqual(["prod"]);
  });

  it("only connects element nodes to other element nodes", () => {
    expect(isElementPair("element", "element")).toBe(true);
    expect(isElementPair("element", "boundary")).toBe(false);
    expect(isElementPair("boundary", "element")).toBe(false);
  });

  it("indexes validation issues onto the subject in the issue path", () => {
    const byId = issuesBySubject([
      { level: "warning", code: "EXPOSED_WITHOUT_AUTH_METADATA", message: "no auth metadata", path: "api" },
      { level: "error", code: "DANGLING_FLOW", message: "missing target", path: "flow-1" },
      { level: "error", code: "MISSING_NAME", message: "blank", path: "api" },
    ]);
    expect(byId.get("api")).toMatchObject({ count: 2, level: "error" });
    expect(byId.get("flow-1")).toMatchObject({ count: 1, level: "error" });
    expect(byId.has("db")).toBe(false);
  });
});
