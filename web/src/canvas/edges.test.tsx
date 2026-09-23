import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

declare global {
  var IS_REACT_ACT_ENVIRONMENT: boolean;
}
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

type EdgeRecord = {
  id: string;
  label?: unknown;
  data?: { protocol?: string; label_along?: number | null };
  selected?: boolean;
};

const harness: { edges: EdgeRecord[]; nodes: unknown[] } = { edges: [], nodes: [] };
const persistView = vi.fn<(snapshot?: { nodes?: unknown[]; edges?: EdgeRecord[] }) => void>();

vi.mock("./canvas-context", async () => {
  const actual = await vi.importActual<typeof import("./canvas-context")>("./canvas-context");
  return { ...actual, useCanvasSheet: () => ({ locked: false, persistView, setEndpointDragging: () => {} }) };
});

// The label is our own markup; React Flow's edge plumbing is replaced so the
// component can render and drag outside a real canvas instance.
vi.mock("@xyflow/react", async () => {
  const actual = await vi.importActual<typeof import("@xyflow/react")>("@xyflow/react");
  return {
    ...actual,
    BaseEdge: () => null,
    EdgeLabelRenderer: ({ children }: { children?: unknown }) => <>{children}</>,
    // A straight source→target chain, which makes the along-the-line maths exact.
    getBezierPath: () => ["M 0,0 L 200,100", 100, 50],
    useUpdateNodeInternals: () => () => {},
    useReactFlow: () => ({
      setEdges: (next: unknown) => {
        const resolved = typeof next === "function" ? (next as (rows: EdgeRecord[]) => EdgeRecord[])(harness.edges) : next;
        harness.edges = resolved as EdgeRecord[];
      },
      setNodes: (next: unknown) => {
        const resolved =
          typeof next === "function" ? (next as (rows: unknown[]) => unknown[])(harness.nodes) : next;
        harness.nodes = resolved as unknown[];
      },
      getEdges: () => harness.edges,
      getNode: () => undefined,
      getInternalNode: () => undefined,
      screenToFlowPosition: (point: { x: number; y: number }) => point,
    }),
  };
});

const { FlowEdgeView } = await import("./edges");

type EdgePropsArg = Parameters<typeof FlowEdgeView>[0];

function edge(overrides: Partial<EdgePropsArg> = {}) {
  return {
    id: "flow-1",
    source: "internet",
    target: "api",
    sourceX: 0,
    sourceY: 0,
    targetX: 200,
    targetY: 100,
    sourcePosition: "right",
    targetPosition: "left",
    label: "Login request",
    data: { protocol: "HTTPS" },
    selected: false,
    ...overrides,
  } as unknown as EdgePropsArg;
}

const mounted: Array<() => void> = [];
afterEach(() => {
  while (mounted.length) mounted.pop()?.();
  document.body.replaceChildren();
});

beforeEach(() => {
  persistView.mockReset();
  harness.edges = [];
  harness.nodes = [];
});

function render(props: Partial<EdgePropsArg> = {}) {
  const container = document.createElement("div");
  document.body.append(container);
  const root = createRoot(container);
  mounted.push(() => act(() => root.unmount()));
  act(() => root.render(<FlowEdgeView {...edge(props)} />));
  return container;
}

function box(container: HTMLElement) {
  const element = container.querySelector(".flow-edge-label");
  if (!element) throw new Error("flow label was not rendered");
  return element as HTMLElement;
}

function labelStyle(container: HTMLElement): CSSStyleDeclaration {
  return box(container).style;
}

function pointer(
  target: EventTarget,
  type: string,
  init: { pointerId?: number; button?: number; clientX?: number; clientY?: number } = {},
) {
  const event = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: init.clientX ?? 0,
    clientY: init.clientY ?? 0,
    button: init.button ?? 0,
  });
  Object.defineProperty(event, "pointerId", { value: init.pointerId ?? 1 });
  act(() => {
    target.dispatchEvent(event);
  });
}

describe("canvas data-flow label", () => {
  it("shows the flow name and keeps the protocol out of the name box", () => {
    const container = render({ label: "Login request", data: { protocol: "HTTPS" } });
    expect(container.querySelector(".flow-edge-label-name")?.textContent).toBe("Login request");
    expect(container.querySelector(".flow-edge-label-protocol")?.textContent).toBe("HTTPS");
    expect(box(container).getAttribute("aria-label")).toBe("Login request data flow, protocol HTTPS");
  });

  it("falls back to the protocol for a flow that has no name yet", () => {
    const container = render({ label: "HTTPS", data: { protocol: "HTTPS" } });
    expect(container.querySelector(".flow-edge-label-name")?.textContent).toBe("HTTPS");
    // The protocol would otherwise be printed twice on the same box.
    expect(container.querySelector(".flow-edge-label-protocol")).toBeNull();
  });

  it("renders nothing when a flow has neither a name nor a protocol", () => {
    const container = render({ label: undefined, data: {} });
    expect(container.querySelector(".flow-edge-label")).toBeNull();
  });

  it("sits on the path's mid-line point when it has never been moved", () => {
    const container = render();
    expect(labelStyle(container).getPropertyValue("--edge-label-x")).toBe("100px");
    expect(labelStyle(container).getPropertyValue("--edge-label-y")).toBe("50px");
  });

  it("keeps a stored position on the line itself, however far away the drag went", () => {
    const container = render({ data: { protocol: "HTTPS", label_along: 0.75 } });
    // 75% of the source→target chain, i.e. exactly on the line.
    expect(Number.parseFloat(labelStyle(container).getPropertyValue("--edge-label-x"))).toBeCloseTo(150, 5);
    expect(Number.parseFloat(labelStyle(container).getPropertyValue("--edge-label-y"))).toBeCloseTo(75, 5);
  });

  it("slides the box along the line instead of letting it leave the flow", () => {
    harness.edges = [{ id: "flow-1", label: "Login request", data: { protocol: "HTTPS" } }];
    const container = render();
    const handle = box(container);

    pointer(handle, "pointerdown", { clientX: 100, clientY: 50 });
    // A pointer 400px off the line still lands on the closest point of it.
    pointer(window, "pointermove", { clientX: 100, clientY: 400 });
    expect(harness.edges[0]?.data?.label_along).toBeCloseTo(0.8927, 4);
    expect(persistView).not.toHaveBeenCalled();
  });

  it("writes the along-the-line position on every drag frame and persists on release", () => {
    harness.edges = [{ id: "flow-1", label: "Login request", data: { protocol: "HTTPS" } }];
    const container = render();
    const handle = box(container);

    pointer(handle, "pointerdown", { clientX: 100, clientY: 50 });
    pointer(window, "pointermove", { clientX: 160, clientY: 90 });
    expect(harness.edges[0]?.data?.label_along).toBeCloseTo(0.82, 4);
    expect(persistView).not.toHaveBeenCalled();

    pointer(window, "pointerup", { clientX: 160, clientY: 90 });
    expect(persistView).toHaveBeenCalledTimes(1);
    const persisted = (persistView.mock.calls[0]![0]?.edges?.[0] as EdgeRecord | undefined)?.data;
    expect(persisted?.label_along).toBeCloseTo(0.82, 4);
  });

  it("stops a hostile drag at the margin so the name never hides under a stamp", () => {
    harness.edges = [{ id: "flow-1", label: "Login request", data: { protocol: "HTTPS" } }];
    const container = render();

    pointer(box(container), "pointerdown", { clientX: 100, clientY: 50 });
    pointer(window, "pointermove", { clientX: -500, clientY: -250 });
    // 24px of a ~223.6px line.
    expect(harness.edges[0]?.data?.label_along).toBeCloseTo(0.1073, 4);
  });

  it("treats a press that never travels as a select, not a label move", () => {
    harness.edges = [{ id: "flow-1", label: "Login request", data: { protocol: "HTTPS" } }];
    const container = render();
    const handle = box(container);

    pointer(handle, "pointerdown", { clientX: 100, clientY: 50 });
    pointer(window, "pointerup", { clientX: 100, clientY: 50 });
    expect(harness.edges[0]?.data?.label_along).toBeUndefined();
    expect(harness.edges[0]?.selected).toBe(true);
    expect(persistView).not.toHaveBeenCalled();
  });

  it("keeps the name, protocol, and waypoints when the label slides", () => {
    harness.edges = [
      { id: "flow-1", label: "Login request", data: { protocol: "HTTPS", label_along: null } },
    ];
    const container = render();
    pointer(box(container), "pointerdown", { clientX: 100, clientY: 50 });
    pointer(window, "pointerup", { clientX: 120, clientY: 70 });
    expect(harness.edges[0]?.label).toBe("Login request");
    expect(harness.edges[0]?.data?.protocol).toBe("HTTPS");
  });

  it("resets a moved label on double-click instead of inserting a waypoint", () => {
    harness.edges = [
      { id: "flow-1", label: "Login request", data: { protocol: "HTTPS", label_along: 0.75 } },
    ];
    const container = render({ data: { protocol: "HTTPS", label_along: 0.75 } });
    const handle = box(container);
    pointer(handle, "pointerdown", { clientX: 150, clientY: 75 });
    pointer(window, "pointermove", { clientX: 180, clientY: 110 });
    pointer(window, "pointerup", { clientX: 180, clientY: 110 });

    act(() => {
      handle.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    });
    expect(harness.edges[0]?.data?.label_along).toBeNull();
    expect(persistView).toHaveBeenCalled();
  });

  it("clears the position with Delete while the name box has keyboard focus", () => {
    harness.edges = [
      { id: "flow-1", label: "Login request", data: { protocol: "HTTPS", label_along: 0.75 } },
    ];
    const container = render({ data: { protocol: "HTTPS", label_along: 0.75 } });
    const handle = box(container);
    pointer(handle, "pointerdown", { clientX: 150, clientY: 75 });
    pointer(window, "pointermove", { clientX: 180, clientY: 110 });
    pointer(window, "pointerup", { clientX: 180, clientY: 110 });

    act(() => {
      handle.dispatchEvent(new KeyboardEvent("keydown", { key: "Delete", bubbles: true, cancelable: true }));
    });
    expect(harness.edges[0]?.data?.label_along).toBeNull();
  });
});
