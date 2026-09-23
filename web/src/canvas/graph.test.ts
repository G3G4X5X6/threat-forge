import { describe, expect, it } from "vitest";
import { toWrite, type Architecture } from "../api";
import {
  affectedIdsForRecord,
  applyBoundaryDelta,
  applyFlagToElements,
  applyLayout,
  architectureFromGraph,
  boundaryDepth,
  clickConnect,
  draftFlow,
  flowCrossesTrustBoundary,
  isElementPair,
  isFlowStamp,
  issueOpenTarget,
  issuesBySubject,
  kitFromProfile,
  kitOf,
  kits,
  layoutGraph,
  linkedRecordsFor,
  acceptedThreatForCandidate,
  evidenceForRelated,
  scenarioTitleForRisk,
  membershipsFromGeometry,
  workChainForThreat,
  nestedParentId,
  nextStrideStep,
  overlayByElement,
  placeNestedZone,
  placeStampInZone,
  pointOnBoundaryRing,
  projectBoundaries,
  projectFlows,
  readFlag,
  removeByIds,
  riskHeatByElement,
  ruleFlagsFor,
  resolveStampPosition,
  snapFlowPoint,
  snapHandleOnRect,
  snapPoint,
  attachmentHandle,
  flowHandlesFromDrop,
  graphNodeRect,
  handlesFacingRects,
  shouldFitCanvas,
  sharedStamps,
  stampDefaults,
  stampSizeFor,
  strideCoverage,
  stridePrompt,
  strideWalk,
  unionRuleFlags,
  normalizeWaypoints,
  normalizeLabelAlong,
  labelAlongForPoint,
  pointAlongChain,
  polylinePath,
  polylineLabelPoint,
  insertWaypoint,
  shouldRemoveWaypoint,
  removeLineBoundaryVertex,
  dropLineBoundaryPoint,
  closestPointOnRect,
  formatFlowHandle,
  handleIdFromPoint,
  parseFlowHandle,
  pointFromHandle,
  smoothFlowPath,
  defaultLineBoundaryPoints,
  lineBoundaryPath,
  linePointsToSheet,
  polylineIntersectsSegment,
  pointOnBoundaryPolyline,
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

  it("persists a line trust boundary polyline and marks flows that cross it", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const next = architectureFromGraph(
      [
        {
          id: "actor",
          type: "element",
          position: { x: 40, y: 40 },
          data: { label: "Actor", type: "external_entity" },
        },
        {
          id: "process",
          type: "element",
          position: { x: 40, y: 280 },
          data: { label: "Process", type: "process" },
        },
        {
          id: "tb",
          type: "boundary",
          position: { x: 20, y: 140 },
          data: {
            label: "Trust boundary",
            shape: "line",
            points: [
              { x: 0, y: 0.5 },
              { x: 1, y: 0.5 },
            ],
          },
          style: { width: 520, height: 120 },
        },
      ],
      [
        {
          id: "flow-1",
          source: "actor",
          target: "process",
          label: "HTTPS",
          data: { authentication_json: '{"required":false}', encryption_json: '{"enabled":true}' },
        },
      ],
      current,
    );
    expect(next.memberships).toEqual([]);
    expect(JSON.parse(next.boundaries[0]!.properties_json)).toMatchObject({
      shape: "line",
      points: [
        { x: 0, y: 0.5 },
        { x: 1, y: 0.5 },
      ],
    });
    expect(JSON.parse(next.flows[0]!.properties_json).crosses_trust_boundary).toBe(true);
    const write = toWrite(next);
    expect(write.boundaries[0]?.properties).toMatchObject({ shape: "line" });
  });

  it("persists an optional on-line name for a line trust boundary", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const hidden = architectureFromGraph(
      [
        {
          id: "tb",
          type: "boundary",
          position: { x: 20, y: 140 },
          data: {
            label: "Corp",
            shape: "line",
            points: [
              { x: 0, y: 0.5 },
              { x: 1, y: 0.5 },
            ],
          },
          style: { width: 520, height: 120 },
        },
      ],
      [],
      current,
    );
    expect(JSON.parse(hidden.boundaries[0]!.properties_json).show_label).toBeUndefined();
    const shown = architectureFromGraph(
      [
        {
          id: "tb",
          type: "boundary",
          position: { x: 20, y: 140 },
          data: {
            label: "Corp",
            shape: "line",
            show_label: true,
            points: [
              { x: 0, y: 0.5 },
              { x: 1, y: 0.5 },
            ],
          },
          style: { width: 520, height: 120 },
        },
      ],
      [],
      hidden,
    );
    expect(JSON.parse(shown.boundaries[0]!.properties_json).show_label).toBe(true);
    const cleared = architectureFromGraph(
      [
        {
          id: "tb",
          type: "boundary",
          position: { x: 20, y: 140 },
          data: {
            label: "Corp",
            shape: "line",
            show_label: false,
            points: [
              { x: 0, y: 0.5 },
              { x: 1, y: 0.5 },
            ],
          },
          style: { width: 520, height: 120 },
        },
      ],
      [],
      shown,
    );
    expect(JSON.parse(cleared.boundaries[0]!.properties_json).show_label).toBeUndefined();
  });

  it("keeps canonical trust zones when the graph projection has not mounted them yet", () => {
    const current = [
      { id: "prod", name: "Production", parent_id: null as string | null, x: 220, y: 48, width: 520, height: 280 },
    ];
    expect(projectBoundaries([], current).map((b) => b.id)).toEqual(["prod"]);
    const vpc = projectBoundaries(
      [{ id: "vpc", name: "VPC", x: 40, y: 40, width: 640, height: 420 }],
      current,
    );
    expect(vpc.map((b) => b.id)).toEqual(["vpc"]);
    expect(projectBoundaries([], current, { allowEmpty: true })).toEqual([]);
  });

  it("stacks a nested cluster above its parent VPC", () => {
    expect(
      boundaryDepth("cluster", [
        { id: "vpc", parent_id: null },
        { id: "cluster", parent_id: "vpc" },
      ]),
    ).toBe(1);
    expect(boundaryDepth("vpc", [{ id: "vpc", parent_id: null }])).toBe(0);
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
      risks: [{ id: "r1", title: "Account takeover", status: "open", level: "high", final_score: 16, threat_id: "t1" }],
      controls: [{ id: "k1", control_id: "authn-required", status: "proposed", threat_id: "t1" }],
    });
    expect(linked.map((row) => row.kind)).toEqual(["candidate", "threat", "scenario", "risk", "control"]);
    expect(linked.find((row) => row.kind === "risk")?.title).toBe("Account takeover");
    expect(linked.find((row) => row.kind === "risk")?.severity).toBe("high");
  });

  it("paints a risk heatmap from the risk rows' own bands", () => {
    const heat = riskHeatByElement(
      [{ id: "t1", affected_element_ids_json: '["api"]' }],
      [
        { threat_id: "t1", level: "low", status: "open" },
        { threat_id: "t1", level: "high", status: "open" },
      ],
    );
    // The worst band on the element wins, and the count still counts every open risk.
    expect(heat.get("api")).toEqual({ count: 2, severity: "high" });
  });

  it("paints a critical heatmap for a configured matrix whose top band is reachable", () => {
    // A 3x3 model's own ladder labels its 9 critical; the canvas must not re-measure the score.
    const heat = riskHeatByElement(
      [{ id: "t1", affected_element_ids_json: '["api"]' }],
      [{ threat_id: "t1", level: "critical", status: "open" }],
    );
    expect(heat.get("api")).toEqual({ count: 1, severity: "critical" });
  });

  it("stamps API and microservice nodes with rule-ready defaults", () => {
    expect(JSON.parse(stampDefaults("api_endpoint"))).toMatchObject({
      internet_exposed: true,
      authentication: { required: false },
      authorization: { required: true },
      mass_assignment: false,
      audit_logging: false,
      rate_limiting: false,
    });
    expect(JSON.parse(stampDefaults("process"))).toMatchObject({
      authentication: { required: false },
      audit_logging: false,
      rate_limiting: false,
      privileged: false,
      host_network: false,
      mass_assignment: false,
    });
    expect(JSON.parse(stampDefaults("microservice"))).toMatchObject({
      privileged: false,
      host_network: false,
      audit_logging: false,
      rate_limiting: false,
      mtls: true,
    });
    expect(JSON.parse(stampDefaults("data_store"))).toMatchObject({
      public: false,
      encryption: { at_rest: false },
    });
    expect(JSON.parse(stampDefaults("queue"))).toMatchObject({
      internet_exposed: false,
      authentication: { required: false },
    });
    expect(JSON.parse(stampDefaults("application"))).toMatchObject({
      internet_exposed: true,
      csrf_protection: true,
      secure_cookies: true,
      audit_logging: false,
      rate_limiting: false,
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

  it("arranges a cluster inside its parent VPC instead of stacking the same box", () => {
    const laid = layoutGraph(
      [{ id: "api", type: "process" }],
      [
        { id: "vpc", parent_id: null },
        { id: "cluster", parent_id: "vpc" },
      ],
      [
        { boundary_id: "vpc", element_id: "api" },
        { boundary_id: "cluster", element_id: "api" },
      ],
    );
    const vpc = laid.boundaries.find((b) => b.id === "vpc")!;
    const cluster = laid.boundaries.find((b) => b.id === "cluster")!;
    expect(cluster.x).toBeGreaterThan(vpc.x);
    expect(cluster.y).toBeGreaterThan(vpc.y);
    expect(cluster.x + cluster.width).toBeLessThan(vpc.x + vpc.width);
    expect(cluster.y + cluster.height).toBeLessThan(vpc.y + vpc.height);
    expect(vpc.width).toBeGreaterThan(cluster.width);
    expect(vpc.height).toBeGreaterThan(cluster.height);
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

  it("click-to-connect drafts a gRPC flow after a source then a target microservice", () => {
    const kinds = { orders: "microservice", billing: "microservice" };
    expect(clickConnect(null, "orders", kinds)).toEqual({ pending: "orders" });
    const done = clickConnect("orders", "billing", kinds);
    expect(done.pending).toBeNull();
    expect(done.flow?.protocol).toBe("gRPC");
    expect(done.flow?.source_id).toBe("orders");
    expect(done.flow?.target_id).toBe("billing");
    expect(done.flow?.authentication_json).toBe('{"required":false}');
    expect(clickConnect("orders", "orders", kinds)).toEqual({ pending: "orders" });
  });

  it("exposes SDL, Web/API, Cloud, and Services stamp kits", () => {
    expect(kitOf("sdl").stamps.map((stamp) => stamp.type)).toEqual(["external_entity", "process", "data_store"]);
    expect(kitOf("sdl").zones).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: "Trust boundary", shape: "line", width: 520, height: 120 }),
      ]),
    );
    expect(kitOf("sdl").method).toMatch(/STRIDE/i);
    expect(kitOf("sdl").packs).toEqual(["core", "stride", "attack"]);
    expect(kitOf("web-api").stamps.map((stamp) => stamp.type)).toContain("api_endpoint");
    expect(kitOf("web-api").method).toMatch(/API/i);
    expect(kitOf("web-api").packs).toEqual(["core", "stride", "web", "api", "attack"]);
    expect(kitOf("cloud").zones.map((zone) => zone.label)).toEqual(["VPC", "Cluster"]);
    expect(kitOf("cloud").method).toMatch(/VPC/i);
    expect(kitOf("cloud").method).toMatch(/encrypt/i);
    expect(kitOf("cloud").packs).toEqual(["core", "stride", "cloud", "container", "attack"]);
    expect(kitOf("microservice").stamps.map((stamp) => stamp.type)).toContain("microservice");
    expect(kitOf("microservice").method).toMatch(/gateway/i);
    expect(kitOf("microservice").packs).toEqual([
      "core",
      "stride",
      "api",
      "container",
      "microservice",
      "attack",
    ]);
  });

  it("exposes a kit-agnostic text stamp that is not part of any modeling kit", () => {
    expect(sharedStamps()).toEqual([{ type: "text", label: "Text" }]);
    for (const kit of kits()) {
      expect(kit.stamps.map((stamp) => stamp.type)).not.toContain("text");
    }
    expect(isFlowStamp("text")).toBe(false);
    expect(isFlowStamp("process")).toBe(true);
    expect(ruleFlagsFor("text")).toEqual([]);
    expect(stampSizeFor("text")).toEqual({ width: 220, height: 100 });
    expect(stampSizeFor("process")).toEqual({ width: 180, height: 72 });
    expect(stampDefaults("text")).toBe("{}");
  });

  it("does not start or complete data flows on a text stamp", () => {
    const kinds = { note: "text", api: "process" };
    expect(clickConnect(null, "note", kinds)).toEqual({ pending: null });
    expect(clickConnect("api", "note", kinds)).toEqual({ pending: "api" });
    expect(clickConnect("note", "api", kinds)).toEqual({ pending: "api" });
  });

  it("leaves text stamps in place when arranging the DFD", () => {
    const next = applyLayout({
      elements: [
        { id: "note", type: "text", position_x: 40, position_y: 320, width: 220, height: 100 },
        { id: "api", type: "process", position_x: 0, position_y: 400, width: 180, height: 72 },
      ],
      boundaries: [],
      memberships: [],
    });
    const byId = Object.fromEntries(next.elements.map((el) => [el.id, el]));
    expect(byId.note).toMatchObject({ position_x: 40, position_y: 320 });
    expect(byId.api!.position_x).not.toBe(0);
  });

  it("exposes STRIDE T/I/E rule flags on store, process, API, and workload types", () => {
    expect(ruleFlagsFor("data_store").map((flag) => flag.label)).toContain("Public store");
    expect(ruleFlagsFor("data_store").map((flag) => flag.label)).toContain("Encryption at rest");
    expect(ruleFlagsFor("microservice").map((flag) => flag.label)).toContain("Privileged workload");
    expect(ruleFlagsFor("microservice").map((flag) => flag.label)).toContain("Host network");
    expect(ruleFlagsFor("process").map((flag) => flag.label)).toEqual(
      expect.arrayContaining(["Privileged workload", "Mass assignment", "Host network"]),
    );
    expect(ruleFlagsFor("api_endpoint").map((flag) => flag.label)).toContain("Mass assignment");
    expect(ruleFlagsFor("api_endpoint").map((flag) => flag.label)).toContain("Authorization required");
    expect(ruleFlagsFor("api_endpoint").map((flag) => flag.label)).not.toContain("Host network");
    expect(ruleFlagsFor("application").map((flag) => flag.label)).toContain("Secure cookies");
    expect(ruleFlagsFor("microservice").map((flag) => flag.label)).toContain("mTLS");
    expect(unionRuleFlags(["data_store", "microservice"]).map((flag) => flag.label)).toEqual(
      expect.arrayContaining(["Public store", "Privileged workload", "Encryption at rest", "Host network"]),
    );
  });

  it("exposes the OWASP API and container hardening rule inputs", () => {
    const apiLabels = ruleFlagsFor("api_endpoint").map((flag) => flag.label);
    expect(apiLabels).toEqual(
      expect.arrayContaining([
        "Response filtering",
        "Request size limit",
        "Fetches user-supplied URL",
        "URL allowlist",
        "Consumes third-party API",
        "Validates third-party response",
        "Debug errors returned",
        "Wildcard CORS",
        "Deprecated version",
      ]),
    );
    // Container hardening inputs belong to workloads, not data stores.
    expect(ruleFlagsFor("microservice").map((flag) => flag.label)).toEqual(
      expect.arrayContaining([
        "Runs as root",
        "Read-only root filesystem",
        "Network policy",
        "Image pinned by digest",
      ]),
    );
    expect(ruleFlagsFor("data_store").map((flag) => flag.label)).not.toContain("Runs as root");
    expect(ruleFlagsFor("data_store").map((flag) => flag.label)).not.toContain("Network policy");
    // Default-true controls are shown from their fallback, so the inspector renders them as on.
    for (const label of [
      "Response filtering",
      "Network policy",
      "Image pinned by digest",
    ]) {
      const flag = ruleFlagsFor("microservice").find((entry) => entry.label === label) ??
        ruleFlagsFor("api_endpoint").find((entry) => entry.label === label);
      expect(flag?.fallback, `${label} should default on`).toBe(true);
    }
    const fetchesUserUrl = ruleFlagsFor("api_endpoint").find(
      (flag) => flag.label === "Fetches user-supplied URL",
    );
    expect(fetchesUserUrl?.fallback).toBeUndefined();
    const deprecated = ruleFlagsFor("api_endpoint").find(
      (flag) => flag.label === "Deprecated version",
    );
    expect(deprecated?.fallback).toBeUndefined();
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

  it("opens inventory validation issues on Assets and canvas issues on the sheet", () => {
    expect(issueOpenTarget({ code: "UNKNOWN_DATA_ELEMENT", path: "pii" })).toEqual({
      tab: "assets",
      focusIds: [],
      selectedId: "pii",
    });
    expect(issueOpenTarget({ code: "UNKNOWN_ASSET_ELEMENT", path: "payments" })).toEqual({
      tab: "assets",
      focusIds: [],
      selectedId: "payments",
    });
    expect(issueOpenTarget({ code: "UNKNOWN_DATA", path: "flow-1" })).toEqual({
      tab: "canvas",
      focusIds: ["flow-1"],
      selectedId: null,
    });
    expect(issueOpenTarget({ code: "DANGLING_FLOW", path: "flow-1" })).toEqual({
      tab: "canvas",
      focusIds: ["flow-1"],
      selectedId: null,
    });
    expect(issueOpenTarget({ code: "UNKNOWN_DATA_ELEMENT", path: "  " })).toBeNull();
  });

  it("projects STRIDE coverage from threats and candidate explanations onto an affected component", () => {
    const buckets = strideCoverage("api", {
      candidates: [
        {
          id: "c1",
          title: "Unauthenticated entry",
          status: "candidate",
          severity: "high",
          affected_element_ids_json: '["api"]',
          explanation_json: '{"stride":"spoofing"}',
        },
        {
          id: "c2",
          title: "Rejected spoof",
          status: "rejected",
          severity: "high",
          affected_element_ids_json: '["api"]',
          explanation_json: '{"stride":"spoofing"}',
        },
      ],
      threats: [
        {
          id: "t1",
          title: "Unencrypted flow",
          status: "open",
          stride: "Information Disclosure",
          affected_element_ids_json: '["api"]',
        },
        {
          id: "t2",
          title: "Closed tampering",
          status: "closed",
          stride: "tampering",
          affected_element_ids_json: '["api"]',
        },
      ],
      scenarios: [],
      risks: [],
      controls: [],
    });
    expect(buckets.map((row) => row.id)).toEqual([
      "spoofing",
      "tampering",
      "repudiation",
      "information-disclosure",
      "denial-of-service",
      "elevation-of-privilege",
    ]);
    expect(buckets.find((row) => row.id === "spoofing")).toMatchObject({
      letter: "S",
      count: 1,
      record: { kind: "candidate", id: "c1" },
    });
    expect(buckets.find((row) => row.id === "information-disclosure")).toMatchObject({
      letter: "I",
      count: 1,
      record: { kind: "threat", id: "t1" },
    });
    expect(buckets.find((row) => row.id === "tampering")?.count).toBe(0);
    expect(buckets.find((row) => row.id === "repudiation")?.record).toBeUndefined();
  });

  it("walks processes left-to-right and advances to the next STRIDE gap", () => {
    const catalog = {
      candidates: [
        {
          id: "c1",
          title: "Unauthenticated entry",
          status: "candidate",
          severity: "high",
          affected_element_ids_json: '["api"]',
          explanation_json: '{"stride":"spoofing"}',
        },
      ],
      threats: [],
      scenarios: [],
      risks: [],
      controls: [],
    };
    const walk = strideWalk(
      [
        { id: "internet", type: "external_entity", position_x: 48 },
        { id: "db", type: "data_store", position_x: 520 },
        { id: "api", type: "process", position_x: 280 },
      ],
      catalog,
    );
    expect(walk.map((step) => step.id)).toEqual(["api", "db"]);
    expect(walk[0]?.uncovered).not.toContain("spoofing");
    expect(walk[0]?.uncovered).toContain("tampering");
    expect(nextStrideStep(null, walk)?.id).toBe("api");
    expect(nextStrideStep("api", walk)?.id).toBe("db");
    expect(nextStrideStep("db", walk)?.id).toBe("api");
    expect(stridePrompt("tampering")).toMatch(/store|rewrite/i);
    expect(stridePrompt("elevation-of-privilege")).not.toMatch(/container/i);
    expect(stridePrompt("elevation-of-privilege")).toMatch(/privileged/i);
    expect(stridePrompt("information-disclosure")).toMatch(/public store/i);
  });

  it("nests a cluster inside the smallest VPC that can hold it", () => {
    const pos = placeNestedZone(
      [{ id: "vpc", x: 40, y: 40, width: 640, height: 420 }],
      { width: 420, height: 260 },
    );
    expect(pos.x).toBeGreaterThanOrEqual(40);
    expect(pos.y).toBeGreaterThanOrEqual(40);
    expect(pos.x + 420).toBeLessThanOrEqual(40 + 640);
    expect(pos.y + 260).toBeLessThanOrEqual(40 + 420);
  });

  it("offsets a second nested zone so two clusters do not share the same origin", () => {
    const vpc = { id: "vpc", x: 40, y: 40, width: 640, height: 420 };
    const first = placeNestedZone([vpc], { width: 200, height: 160 });
    const second = placeNestedZone(
      [vpc, { id: "c1", ...first, width: 200, height: 160 }],
      { width: 200, height: 160 },
      [{ id: "c1", ...first, width: 200, height: 160 }],
    );
    expect(second.x !== first.x || second.y !== first.y).toBe(true);
    expect(second.x).toBeGreaterThanOrEqual(40);
    expect(second.y).toBeGreaterThanOrEqual(40);
    expect(second.x + 200).toBeLessThanOrEqual(40 + 640);
    expect(second.y + 160).toBeLessThanOrEqual(40 + 420);
  });

  it("stamps a workload inside the selected trust zone", () => {
    const pos = placeStampInZone(
      [
        { id: "vpc", x: 40, y: 40, width: 640, height: 420 },
        { id: "mesh", x: 400, y: 80, width: 260, height: 200 },
      ],
      "mesh",
      { width: 180, height: 72 },
    );
    expect(pos.x).toBeGreaterThanOrEqual(400);
    expect(pos.y).toBeGreaterThanOrEqual(80);
    expect(pos.x + 180).toBeLessThanOrEqual(400 + 260);
    expect(pos.y + 72).toBeLessThanOrEqual(80 + 200);
  });

  it("offsets a second stamp so two workloads do not share the same origin", () => {
    const zone = { id: "mesh", x: 40, y: 40, width: 560, height: 320 };
    const first = placeStampInZone([zone], "mesh", { width: 180, height: 72 });
    const second = placeStampInZone([zone], "mesh", { width: 180, height: 72 }, [
      { ...first, width: 180, height: 72 },
    ]);
    expect(second.x !== first.x || second.y !== first.y).toBe(true);
    expect(second.x).toBeGreaterThanOrEqual(40);
    expect(second.y).toBeGreaterThanOrEqual(40);
    expect(second.x + 180).toBeLessThanOrEqual(40 + 560);
    expect(second.y + 72).toBeLessThanOrEqual(40 + 320);
    const openFirst = placeStampInZone([], null, { width: 180, height: 72 });
    const openSecond = placeStampInZone([], null, { width: 180, height: 72 }, [
      { ...openFirst, width: 180, height: 72 },
    ]);
    expect(openSecond.x !== openFirst.x || openSecond.y !== openFirst.y).toBe(true);
  });

  it("snaps coordinates to a 20px grid", () => {
    expect(snapPoint(47, 93, 20)).toEqual({ x: 40, y: 100 });
    expect(snapPoint(50, 10, 20)).toEqual({ x: 60, y: 20 });
    expect(snapPoint(0, 0, 20)).toEqual({ x: 0, y: 0 });
  });

  it("snaps pane placement points to the 20px grid", () => {
    expect(snapFlowPoint(48, 61)).toEqual({ x: 40, y: 60 });
  });

  it("uses an explicit pane point for stamp placement instead of auto layout", () => {
    expect(resolveStampPosition({ x: 48, y: 61 }, { x: 0, y: 0 })).toEqual({ x: 40, y: 60 });
    expect(resolveStampPosition(undefined, { x: 100, y: 120 })).toEqual({ x: 100, y: 120 });
  });

  it("normalizes waypoints by snapping and dropping invalid points", () => {
    expect(
      normalizeWaypoints([
        { x: 48, y: 61 },
        { x: "nope", y: 20 },
        { x: Number.NaN, y: 20 },
        null,
      ]),
    ).toEqual([{ x: 40, y: 60 }]);
    expect(normalizeWaypoints([])).toBeUndefined();
    expect(normalizeWaypoints(undefined)).toBeUndefined();
  });

  it("normalizes a name box position along the line and rejects anything off the line", () => {
    expect(normalizeLabelAlong(0.25)).toBe(0.25);
    expect(normalizeLabelAlong(0)).toBe(0);
    expect(normalizeLabelAlong(1)).toBe(1);
    // Stored fractions are rounded so the property stays short.
    expect(normalizeLabelAlong(0.42372881355932207)).toBe(0.4237);
    expect(normalizeLabelAlong(-0.1)).toBeUndefined();
    expect(normalizeLabelAlong(1.1)).toBeUndefined();
    expect(normalizeLabelAlong(Number.NaN)).toBeUndefined();
    expect(normalizeLabelAlong("0.5")).toBeUndefined();
    expect(normalizeLabelAlong(null)).toBeUndefined();
    expect(normalizeLabelAlong(undefined)).toBeUndefined();
  });

  it("resolves a fraction back to a point on the line and projects a point back to a fraction", () => {
    const chain = [
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 100 },
    ];
    expect(pointAlongChain(chain, 0)).toEqual({ x: 0, y: 0 });
    expect(pointAlongChain(chain, 0.5)).toEqual({ x: 100, y: 0 });
    expect(pointAlongChain(chain, 1)).toEqual({ x: 100, y: 100 });

    expect(labelAlongForPoint(chain, { x: 50, y: 0 })).toBe(0.25);
    // A pointer that strays far off the line is still pinned onto it, near the
    // end it was dragged towards but never under the stamp.
    const pinned = labelAlongForPoint(chain, { x: 50, y: 400 });
    expect(pinned).toBe(0.88);
    expect(pointAlongChain(chain, pinned).x).toBeGreaterThanOrEqual(76);
  });

  it("keeps a dragged name box clear of the stamps at both ends of the line", () => {
    const chain = [
      { x: 0, y: 0 },
      { x: 1000, y: 0 },
    ];
    // The margin is 24px of a 1000px line, so the ends stay reachable but not under a stamp.
    expect(labelAlongForPoint(chain, { x: -80, y: 0 })).toBe(0.024);
    expect(labelAlongForPoint(chain, { x: 1080, y: 0 })).toBe(0.976);
    expect(pointAlongChain(chain, labelAlongForPoint(chain, { x: -80, y: 0 }))).toEqual({ x: 24, y: 0 });
  });

  it("falls back to the midpoint when the line has no length to walk", () => {
    expect(labelAlongForPoint([], { x: 0, y: 0 })).toBe(0.5);
    expect(labelAlongForPoint([{ x: 5, y: 5 }], { x: 0, y: 0 })).toBe(0.5);
    expect(
      labelAlongForPoint(
        [
          { x: 5, y: 5 },
          { x: 5, y: 5 },
        ],
        { x: 0, y: 0 },
      ),
    ).toBe(0.5);
  });

  it("builds an M/L polyline and a label point on the path", () => {
    expect(polylinePath([
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 80 },
    ])).toBe("M 0,0 L 100,0 L 100,80");
    expect(polylineLabelPoint([
      { x: 0, y: 0 },
      { x: 100, y: 0 },
    ])).toEqual({ x: 50, y: 0 });
  });

  it("builds a smooth cubic path through waypoints that stays curved", () => {
    const bent = smoothFlowPath([
      { x: 0, y: 0 },
      { x: 100, y: 80 },
      { x: 200, y: 0 },
    ]);
    expect(bent.path.startsWith("M 0,0")).toBe(true);
    expect(bent.path).toContain(" C ");
    expect(bent.path).not.toMatch(/ L /);
    expect(bent.label).toEqual({ x: 150, y: 40 });
  });

  it("inserts a waypoint on the nearest segment and removes near endpoints", () => {
    const ends = [
      { x: 0, y: 0 },
      { x: 200, y: 0 },
    ];
    expect(insertWaypoint(ends, { x: 100, y: 40 })).toEqual([
      { x: 0, y: 0 },
      { x: 100, y: 40 },
      { x: 200, y: 0 },
    ]);
    expect(shouldRemoveWaypoint({ x: 5, y: 3 }, { x: 0, y: 0 }, { x: 200, y: 0 })).toBe(true);
    expect(shouldRemoveWaypoint({ x: 100, y: 40 }, { x: 0, y: 0 }, { x: 200, y: 0 })).toBe(false);
    const chain = [
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 100, y: 100 },
    ];
    expect(insertWaypoint(chain, { x: 50, y: 20 })).toEqual([
      { x: 0, y: 0 },
      { x: 60, y: 20 },
      { x: 100, y: 0 },
      { x: 100, y: 100 },
    ]);
    expect(insertWaypoint(chain, { x: 110, y: 60 })).toEqual([
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 120, y: 60 },
      { x: 100, y: 100 },
    ]);
  });

  it("removes an inner line-boundary vertex and drops one dragged onto an endpoint", () => {
    const bent = [
      { x: 0, y: 0.5 },
      { x: 0.5, y: 0 },
      { x: 1, y: 0.5 },
    ];
    const size = { width: 520, height: 120 };
    expect(removeLineBoundaryVertex(bent, 1)).toEqual([
      { x: 0, y: 0.5 },
      { x: 1, y: 0.5 },
    ]);
    expect(removeLineBoundaryVertex(bent, 0)).toEqual(bent);
    expect(removeLineBoundaryVertex(defaultLineBoundaryPoints(), 1)).toEqual(defaultLineBoundaryPoints());
    expect(dropLineBoundaryPoint(bent, 1, { x: 0.02, y: 0.5 }, size)).toEqual([
      { x: 0, y: 0.5 },
      { x: 1, y: 0.5 },
    ]);
    expect(dropLineBoundaryPoint(bent, 1, { x: 0.5, y: 0 }, size)).toEqual(bent);
    expect(dropLineBoundaryPoint(bent, 0, { x: 1, y: 0.5 }, size)).toHaveLength(3);
  });

  it("places stamps and nested zones on the 20px grid", () => {
    const zone = { id: "mesh", x: 40, y: 40, width: 560, height: 320 };
    const stamp = placeStampInZone([zone], "mesh", { width: 180, height: 72 });
    expect(stamp.x % 20).toBe(0);
    expect(stamp.y % 20).toBe(0);
    const nested = placeNestedZone([zone], { width: 200, height: 160 });
    expect(nested.x % 20).toBe(0);
    expect(nested.y % 20).toBe(0);
    const open = placeStampInZone([], null, { width: 180, height: 72 });
    expect(open.x % 20).toBe(0);
    expect(open.y % 20).toBe(0);
  });

  it("detects the trust-boundary ring for hit-testing while ignoring the hollow interior", () => {
    const zone = { id: "prod", x: 100, y: 80, width: 400, height: 240 };
    expect(pointOnBoundaryRing(zone, 100, 80, 12)).toBe(true);
    expect(pointOnBoundaryRing(zone, 300, 80, 12)).toBe(true);
    expect(pointOnBoundaryRing(zone, 100, 200, 12)).toBe(true);
    expect(pointOnBoundaryRing(zone, 498, 200, 12)).toBe(true);
    expect(pointOnBoundaryRing(zone, 300, 200, 12)).toBe(false);
    expect(pointOnBoundaryRing(zone, 50, 50, 12)).toBe(false);
  });

  it("treats a line trust boundary as a stretchable divider, not a containing zone", () => {
    const band = { id: "tb", x: 200, y: 80, width: 520, height: 120, shape: "line" as const };
    expect(defaultLineBoundaryPoints()).toEqual([
      { x: 0, y: 0.5 },
      { x: 1, y: 0.5 },
    ]);
    expect(membershipsFromGeometry([api], [band])).toEqual([]);
    const sheet = linePointsToSheet(band, [
      { x: 0, y: 0.5 },
      { x: 1, y: 0.5 },
    ]);
    expect(sheet).toEqual([
      { x: 200, y: 140 },
      { x: 720, y: 140 },
    ]);
    expect(pointOnBoundaryPolyline(sheet, 460, 140, 12)).toBe(true);
    expect(pointOnBoundaryPolyline(sheet, 460, 200, 12)).toBe(false);
    expect(polylineIntersectsSegment(sheet, { x: 460, y: 40 }, { x: 460, y: 240 })).toBe(true);
    expect(polylineIntersectsSegment(sheet, { x: 460, y: 40 }, { x: 480, y: 60 })).toBe(false);
  });

  it("draws a line trust boundary with the same smooth cubic as a data flow", () => {
    const size = { width: 520, height: 120 };
    const bent = lineBoundaryPath(
      [
        { x: 0, y: 0.5 },
        { x: 0.5, y: 0 },
        { x: 1, y: 0.5 },
      ],
      size,
    );
    const expected = smoothFlowPath([
      { x: 0, y: 60 },
      { x: 260, y: 0 },
      { x: 520, y: 60 },
    ]).path;
    expect(bent).toBe(expected);
    expect(bent).toContain(" C ");
    expect(bent).not.toMatch(/ L /);
    expect(
      lineBoundaryPath(
        [
          { x: 0, y: 0.5 },
          { x: 1, y: 0.5 },
        ],
        size,
      ),
    ).toBe(smoothFlowPath([{ x: 0, y: 60 }, { x: 520, y: 60 }]).path);
  });

  it("projects graph nodes and edges back into domain architecture with memberships and crossing flows", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
        {
          id: "prod",
          type: "boundary",
          position: { x: 220, y: 48 },
          data: { label: "Production" },
          style: { width: 520, height: 280 },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          label: "HTTPS",
          data: { authentication_json: '{"required":false}', encryption_json: '{"enabled":true}' },
        },
      ],
      current,
    );
    expect(next.elements.map((el) => el.id)).toEqual(["internet", "api"]);
    expect(next.memberships).toEqual([{ boundary_id: "prod", element_id: "api" }]);
    expect(next.boundaries[0]).toMatchObject({ id: "prod", name: "Production", parent_id: null });
    expect(JSON.parse(next.flows[0]!.properties_json).crosses_trust_boundary).toBe(true);
    expect(next.flows[0]).toMatchObject({
      id: "flow-1",
      source_id: "internet",
      target_id: "api",
      protocol: "HTTPS",
    });
  });

  it("keeps classified flow properties when projecting the sheet", () => {
    const current: Architecture = {
      elements: [],
      flows: [
        {
          id: "flow-1",
          source_id: "store",
          target_id: "api",
          authentication_json: "{}",
          encryption_json: '{"enabled":false}',
          properties_json: '{"classification":"restricted","confidentiality":"high"}',
          data_ids_json: "[]",
        },
      ],
      boundaries: [],
      memberships: [],
    };
    const next = architectureFromGraph(
      [
        { id: "store", type: "element", position: { x: 40, y: 40 }, data: { label: "DB", type: "data_store" } },
        { id: "api", type: "element", position: { x: 240, y: 40 }, data: { label: "API", type: "api_endpoint" } },
      ],
      [{ id: "flow-1", source: "store", target: "api", label: "SQL" }],
      current,
    );
    const properties = JSON.parse(next.flows[0]?.properties_json ?? "{}") as Record<string, unknown>;
    expect(properties.classification).toBe("restricted");
    expect(properties.confidentiality).toBe("high");
  });

  it("keeps data ids already stored on a flow", () => {
    const current: Architecture = {
      elements: [],
      flows: [
        {
          id: "flow-1",
          source_id: "store",
          target_id: "api",
          authentication_json: "{}",
          encryption_json: "{}",
          properties_json: "{}",
          data_ids_json: "[\"pii\"]",
        },
      ],
      boundaries: [],
      memberships: [],
    };
    const next = architectureFromGraph(
      [
        { id: "store", type: "element", position: { x: 40, y: 40 }, data: { label: "DB", type: "data_store" } },
        { id: "api", type: "element", position: { x: 240, y: 40 }, data: { label: "API", type: "api_endpoint" } },
      ],
      [{ id: "flow-1", source: "store", target: "api", label: "SQL" }],
      current,
    );
    expect(next.flows[0]?.data_ids_json).toBe("[\"pii\"]");
  });

  it("persists and projects the source/target handle sides chosen while connecting", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          sourceHandle: "right",
          targetHandle: "left",
          label: "HTTPS",
          data: { authentication_json: '{"required":false}', encryption_json: '{"enabled":true}' },
        },
      ],
      current,
    );
    expect(JSON.parse(next.flows[0]!.properties_json)).toMatchObject({
      source_handle: "right",
      target_handle: "left",
      crosses_trust_boundary: false,
    });
    const projected = projectFlows(next.flows, new Map(), new Map());
    expect(projected[0]).toMatchObject({
      id: "flow-1",
      source: "internet",
      target: "api",
      sourceHandle: "right",
      targetHandle: "left",
    });
  });

  it("parses side-only handles as the midpoint and offset ids along that side", () => {
    expect(parseFlowHandle("right")).toEqual({ side: "right", offset: 0.5 });
    expect(parseFlowHandle("top:0.25")).toEqual({ side: "top", offset: 0.25 });
    expect(parseFlowHandle("left:1.4")).toEqual({ side: "left", offset: 1 });
    expect(parseFlowHandle("bottom:-0.2")).toEqual({ side: "bottom", offset: 0 });
    expect(parseFlowHandle("nope")).toBeUndefined();
    expect(parseFlowHandle("right:foo")).toEqual({ side: "right", offset: 0.5 });
  });

  it("formats midpoints as bare sides so existing flows stay compatible", () => {
    expect(formatFlowHandle({ side: "left", offset: 0.5 })).toBe("left");
    expect(formatFlowHandle({ side: "top", offset: 0.25 })).toBe("top:0.25");
    expect(formatFlowHandle({ side: "right", offset: 0.5004 })).toBe("right");
  });

  it("projects a pointer onto the closest point on a stamp rectangle", () => {
    const rect = { id: "n", x: 0, y: 0, width: 180, height: 72 };
    expect(closestPointOnRect(rect, 200, 36)).toEqual({ side: "right", offset: 0.5, x: 180, y: 36 });
    expect(closestPointOnRect(rect, 45, -10)).toEqual({ side: "top", offset: 0.25, x: 45, y: 0 });
    expect(closestPointOnRect(rect, 90, 10)).toMatchObject({ side: "top", offset: 0.5, x: 90, y: 0 });
    expect(closestPointOnRect(rect, 170, 60)).toMatchObject({ side: "right", x: 180 });
  });

  it("encodes and decodes a sheet point as a persistable handle id", () => {
    const rect = { id: "n", x: 100, y: 50, width: 180, height: 72 };
    expect(handleIdFromPoint(rect, 280, 68)).toBe("right:0.25");
    expect(handleIdFromPoint(rect, 190, 50)).toBe("top");
    expect(pointFromHandle(rect, { side: "right", offset: 0.25 })).toEqual({ x: 280, y: 68 });
    expect(pointFromHandle(rect, { side: "top", offset: 0.5 })).toEqual({ x: 190, y: 50 });
  });

  it("keeps a small drag along a stamp edge instead of snapping back to the grid", () => {
    const rect = { id: "n", x: 100, y: 40, width: 180, height: 72 };
    expect(snapHandleOnRect(rect, 190, 40)).toBe("top");
    expect(snapHandleOnRect(rect, 198, 40)).toBe("top:0.544");
    expect(snapHandleOnRect(rect, 280, 44)).toBe("right:0.056");
  });

  it("treats connect-rail ids as the midpoint of that side", () => {
    expect(parseFlowHandle("rail-right")).toEqual({ side: "right", offset: 0.5 });
    expect(formatFlowHandle({ side: "right", offset: 0.5 })).toBe("right");
  });

  it("commits a drop from pointer coordinates instead of XYFlow's rail midpoint", () => {
    const source = { id: "a", x: 0, y: 0, width: 180, height: 72 };
    const target = { id: "b", x: 300, y: 0, width: 180, height: 72 };
    expect(attachmentHandle(source, { x: 20, y: -4 }, "rail-top")).toBe("top:0.111");
    expect(attachmentHandle(source, null, "rail-top")).toBe("top");
    expect(flowHandlesFromDrop(source, target, { x: 45, y: -8 }, { x: 310, y: 60 })).toEqual({
      sourceHandle: "top:0.25",
      targetHandle: "left:0.833",
    });
  });

  it("places click-connect handles on the facing sides, not default midpoints", () => {
    const source = { id: "a", x: 0, y: 0, width: 180, height: 72 };
    const target = { id: "b", x: 300, y: 0, width: 180, height: 72 };
    expect(handlesFacingRects(source, target)).toEqual({
      sourceHandle: "right",
      targetHandle: "left",
    });
  });

  it("fits the sheet when a graph first has measured nodes, not on later refetches", () => {
    expect(
      shouldFitCanvas({ graphKey: "a|b", fittedKey: "", nodesInitialized: true, nodeCount: 3 }),
    ).toBe(true);
    expect(
      shouldFitCanvas({ graphKey: "a|b", fittedKey: "a|b", nodesInitialized: true, nodeCount: 3 }),
    ).toBe(false);
    expect(
      shouldFitCanvas({ graphKey: "a|b", fittedKey: "", nodesInitialized: false, nodeCount: 3 }),
    ).toBe(false);
    expect(
      shouldFitCanvas({ graphKey: "a|b", fittedKey: "", nodesInitialized: true, nodeCount: 0 }),
    ).toBe(false);
    expect(
      shouldFitCanvas({ graphKey: "", fittedKey: "", nodesInitialized: true, nodeCount: 3 }),
    ).toBe(false);
    expect(
      shouldFitCanvas({ graphKey: "a|b|c", fittedKey: "a|b", nodesInitialized: true, nodeCount: 4 }),
    ).toBe(true);
  });

  it("uses an internal node's absolute position for edge attachment", () => {
    expect(
      graphNodeRect({
        id: "n",
        position: { x: 10, y: 10 },
        internals: { positionAbsolute: { x: 100, y: 80 } },
        style: { width: 180, height: 72 },
      }),
    ).toMatchObject({ id: "n", x: 100, y: 80, width: 180, height: 72 });
  });

  it("persists and projects offset handle ids beside waypoints", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          sourceHandle: "right:0.25",
          targetHandle: "left:0.75",
          label: "HTTPS",
          data: { authentication_json: '{"required":false}', encryption_json: '{"enabled":true}' },
        },
      ],
      current,
    );
    expect(JSON.parse(next.flows[0]!.properties_json)).toMatchObject({
      source_handle: "right:0.25",
      target_handle: "left:0.75",
    });
    const projected = projectFlows(next.flows, new Map(), new Map());
    expect(projected[0]).toMatchObject({
      sourceHandle: "right:0.25",
      targetHandle: "left:0.75",
    });
  });

  it("persists and projects flow waypoints beside handle sides", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          sourceHandle: "right",
          targetHandle: "left",
          label: "HTTPS",
          data: {
            authentication_json: '{"required":false}',
            encryption_json: '{"enabled":true}',
            waypoints: [{ x: 200, y: 80 }],
          },
        },
      ],
      current,
    );
    expect(JSON.parse(next.flows[0]!.properties_json)).toMatchObject({
      source_handle: "right",
      target_handle: "left",
      waypoints: [{ x: 200, y: 80 }],
    });
    const projected = projectFlows(next.flows, new Map(), new Map());
    expect(projected[0]?.waypoints).toEqual([{ x: 200, y: 80 }]);

    const cleared = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          sourceHandle: "right",
          targetHandle: "left",
          label: "HTTPS",
          data: {
            authentication_json: '{"required":false}',
            encryption_json: '{"enabled":true}',
            waypoints: [],
          },
        },
      ],
      next,
    );
    expect(JSON.parse(cleared.flows[0]!.properties_json).waypoints).toBeUndefined();
  });

  it("projects the flow name and label position beside the protocol", () => {
    const flows: Architecture["flows"] = [
      {
        id: "named",
        source_id: "internet",
        target_id: "api",
        name: "Login request",
        protocol: "HTTPS",
        authentication_json: "{}",
        encryption_json: "{}",
        properties_json: JSON.stringify({ label_along: 0.25 }),
      },
      {
        id: "unnamed",
        source_id: "internet",
        target_id: "api",
        protocol: "SQL",
        authentication_json: "{}",
        encryption_json: "{}",
        properties_json: "{}",
      },
    ];
    const projected = projectFlows(flows, new Map(), new Map());
    expect(projected[0]).toMatchObject({
      name: "Login request",
      protocol: "HTTPS",
      label_along: 0.25,
    });
    // A flow without a name still exposes its protocol, so the box is never blank.
    expect(projected[1]).toMatchObject({ name: undefined, protocol: "SQL", label_along: undefined });
  });

  it("persists a dragged label position without writing the name back into the protocol", () => {
    const current: Architecture = { elements: [], flows: [], boundaries: [], memberships: [] };
    const nodes = [
      {
        id: "internet",
        type: "element",
        position: { x: 48, y: 140 },
        data: { label: "Internet", type: "external_entity" },
      },
      {
        id: "api",
        type: "element",
        position: { x: 280, y: 140 },
        data: { label: "API", type: "process" },
      },
    ];
    const next = architectureFromGraph(
      nodes,
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          label: "Login request",
          data: {
            protocol: "HTTPS",
            authentication_json: '{"required":false}',
            encryption_json: '{"enabled":true}',
            label_along: 0.42372881355932207,
          },
        },
      ],
      current,
    );
    expect(next.flows[0]).toMatchObject({ name: "Login request", protocol: "HTTPS" });
    const properties = JSON.parse(next.flows[0]!.properties_json);
    expect(properties.label_along).toBe(0.4237);

    const projected = projectFlows(next.flows, new Map(), new Map());
    expect(projected[0]?.label_along).toBe(0.4237);
    // The name belongs on the edge label, so it must not leak into the protocol.
    expect(projected[0]?.protocol).toBe("HTTPS");
  });

  it("keeps a stored label position when edge data does not mention one and clears it on reset", () => {
    const current: Architecture = {
      elements: [],
      flows: [
        {
          id: "flow-1",
          source_id: "internet",
          target_id: "api",
          name: "Login request",
          protocol: "HTTPS",
          authentication_json: "{}",
          encryption_json: "{}",
          properties_json: JSON.stringify({ label_along: 0.25 }),
        },
      ],
      boundaries: [],
      memberships: [],
    };
    const nodes = [
      {
        id: "internet",
        type: "element",
        position: { x: 48, y: 140 },
        data: { label: "Internet", type: "external_entity" },
      },
      {
        id: "api",
        type: "element",
        position: { x: 280, y: 140 },
        data: { label: "API", type: "process" },
      },
    ];
    // An inspector edit patches only the protocol/auth fields, so the dragged
    // position has to survive an edge that carries no label_along at all.
    const patched = architectureFromGraph(
      nodes,
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          label: "Login request",
          data: { protocol: "gRPC", authentication_json: "{}", encryption_json: "{}" },
        },
      ],
      current,
    );
    expect(JSON.parse(patched.flows[0]!.properties_json).label_along).toBe(0.25);

    // The label reset sends an explicit null, which drops the stored position.
    const reset = architectureFromGraph(
      nodes,
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          label: "Login request",
          data: { protocol: "gRPC", authentication_json: "{}", encryption_json: "{}", label_along: null },
        },
      ],
      current,
    );
    expect(JSON.parse(reset.flows[0]!.properties_json).label_along).toBeUndefined();
  });

  it("keeps an existing flow name when the edge label is blank", () => {
    const current: Architecture = {
      elements: [],
      flows: [
        {
          id: "flow-1",
          source_id: "internet",
          target_id: "api",
          name: "Login request",
          protocol: "HTTPS",
          authentication_json: "{}",
          encryption_json: "{}",
          properties_json: "{}",
        },
      ],
      boundaries: [],
      memberships: [],
    };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          label: "   ",
          data: { protocol: "HTTPS", authentication_json: "{}", encryption_json: "{}" },
        },
      ],
      current,
    );
    expect(next.flows[0]?.name).toBe("Login request");
  });

  it("keeps existing flow waypoints when inspector edits edge data without waypoints", () => {
    const current: Architecture = {
      elements: [],
      flows: [
        {
          id: "flow-1",
          source_id: "internet",
          target_id: "api",
          protocol: "HTTPS",
          authentication_json: '{"required":false}',
          encryption_json: '{"enabled":true}',
          properties_json: JSON.stringify({
            source_handle: "right",
            target_handle: "left",
            waypoints: [{ x: 200, y: 80 }],
          }),
        },
      ],
      boundaries: [],
      memberships: [],
    };
    const next = architectureFromGraph(
      [
        {
          id: "internet",
          type: "element",
          position: { x: 48, y: 140 },
          data: { label: "Internet", type: "external_entity" },
        },
        {
          id: "api",
          type: "element",
          position: { x: 280, y: 140 },
          data: { label: "API", type: "process" },
        },
      ],
      [
        {
          id: "flow-1",
          source: "internet",
          target: "api",
          sourceHandle: "right",
          targetHandle: "left",
          label: "HTTPS",
          data: {
            authentication_json: '{"required":true}',
            encryption_json: '{"enabled":false}',
          },
        },
      ],
      current,
    );
    expect(JSON.parse(next.flows[0]!.properties_json).waypoints).toEqual([{ x: 200, y: 80 }]);
    expect(next.flows[0]).toMatchObject({
      authentication_json: '{"required":true}',
      encryption_json: '{"enabled":false}',
    });
  });

  it("resolves canvas subjects for scenarios, risks, and controls through the linked threat", () => {
    const catalog = {
      threats: [
        {
          id: "t1",
          affected_element_ids_json: '["api","flow-1"]',
        },
      ],
    };
    expect(affectedIdsForRecord({ affected_element_ids_json: '["db"]' }, catalog)).toEqual(["db"]);
    expect(affectedIdsForRecord({ threat_id: "t1" }, catalog)).toEqual(["api", "flow-1"]);
    expect(affectedIdsForRecord({ threat_id: "missing" }, catalog)).toEqual([]);
  });

  it("maps a stored model profile onto the matching modeling kit", () => {
    expect(kits().map((kit) => kit.id)).toEqual(["sdl", "web-api", "cloud", "microservice"]);
    expect(kitFromProfile("sdl")).toBe("sdl");
    expect(kitFromProfile("cloud-native")).toBe("cloud");
    expect(kitFromProfile("services")).toBe("microservice");
    expect(kitFromProfile("unknown")).toBe("web-api");
    for (const kit of kits()) {
      expect(kit.method, kit.id).toMatch(/restricted data/i);
    }
  });

  it("paints threat overlay marks onto flows as well as components", () => {
    const marks = overlayByElement([
      {
        status: "candidate",
        severity: "high",
        affected_element_ids_json: '["flow-1"]',
      },
    ]);
    const flows = projectFlows(
      [
        {
          id: "flow-1",
          source_id: "internet",
          target_id: "api",
          protocol: "HTTPS",
          authentication_json: '{"required":false}',
          encryption_json: '{"enabled":true}',
          properties_json: '{"crosses_trust_boundary":true}',
        },
      ],
      marks,
      new Map(),
    );
    expect(flows[0]?.overlay).toEqual({ count: 1, severity: "high" });
    expect(flows[0]?.crosses).toBe(true);
  });
});

describe("accepted threat work chain", () => {
  const catalog = {
    threats: [
      {
        id: "t1",
        title: "Missing auth",
        candidate_id: "c1",
        status: "open",
        severity: "high",
        description: '{"text":"No auth on inbound HTTPS"}',
        affected_element_ids_json: '["api"]',
      },
    ],
    scenarios: [{ id: "s1", title: "Missing auth scenario", threat_id: "t1", actor: "unspecified attacker" }],
    risks: [{ id: "r1", title: "Missing auth", threat_id: "t1", status: "open", level: "high", final_score: 16 }],
    controls: [{ id: "k1", control_id: "authn-required", threat_id: "t1", status: "not_implemented" }],
    findings: [{ id: "f1", title: "Missing auth", threat_id: "t1", status: "open", severity: "high" }],
    remediations: [{ id: "m1", title: "Remediate Missing auth", finding_id: "f1", status: "open" }],
    evidence: [
      {
        id: "e1",
        title: "Evidence for Missing auth",
        related_type: "threat",
        related_id: "t1",
        body: '{"text":"No auth on inbound HTTPS"}',
      },
      { id: "e2", title: "Other", related_type: "threat", related_id: "t2", body: "{}" },
    ],
  };

  it("names the scenario a risk was recorded against", () => {
    expect(scenarioTitleForRisk({ scenario_id: "s1" }, catalog.scenarios)).toBe("Missing auth scenario");
    expect(scenarioTitleForRisk({ scenario_id: "  " }, catalog.scenarios)).toBeNull();
    expect(scenarioTitleForRisk({}, catalog.scenarios)).toBeNull();
    expect(scenarioTitleForRisk({ scenario_id: "gone" }, catalog.scenarios)).toBe("missing");
  });

  it("finds the threat created from an accepted candidate", () => {
    expect(acceptedThreatForCandidate("c1", catalog.threats)?.id).toBe("t1");
    expect(acceptedThreatForCandidate("missing", catalog.threats)).toBeUndefined();
  });

  it("builds the scenario, risk, control, finding, and remediation chain for a threat", () => {
    const chain = workChainForThreat("t1", catalog);
    expect(chain.map((row) => row.kind)).toEqual(["scenario", "risk", "control", "finding", "remediation"]);
    expect(chain.find((row) => row.kind === "risk")?.title).toBe("Missing auth");
    expect(chain.find((row) => row.kind === "risk")?.severity).toBe("high");
    expect(chain.find((row) => row.kind === "finding")?.tab).toBe("findings");
    expect(chain.find((row) => row.kind === "remediation")?.tab).toBe("remediation");
  });

  it("collects evidence attached to a related record", () => {
    const items = evidenceForRelated("threat", "t1", catalog.evidence);
    expect(items).toHaveLength(1);
    expect(items[0]?.title).toBe("Evidence for Missing auth");
    expect(items[0]?.body).toBe('{"text":"No auth on inbound HTTPS"}');
  });

  it("resolves canvas focus from a finding through its parent threat", () => {
    expect(affectedIdsForRecord({ id: "f1", threat_id: "t1" }, { threats: catalog.threats })).toEqual(["api"]);
  });

  it("resolves canvas focus from a remediation task through its finding", () => {
    expect(
      affectedIdsForRecord(
        { id: "m1", finding_id: "f1" },
        { threats: catalog.threats, findings: catalog.findings },
      ),
    ).toEqual(["api"]);
  });
});
