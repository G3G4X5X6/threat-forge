import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

declare global {
  var IS_REACT_ACT_ENVIRONMENT: boolean;
}
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const setNodes = vi.fn();
const setEdges = vi.fn();

// The node plate is rendered outside a React Flow canvas here, so the hooks it
// reads are stubbed. Everything asserted below is our own markup and handler.
vi.mock("@xyflow/react", async () => {
  const actual = await vi.importActual<typeof import("@xyflow/react")>("@xyflow/react");
  return {
    ...actual,
    useEdges: () => [],
    useReactFlow: () => ({
      setNodes,
      setEdges,
      getNodes: () => [],
      screenToFlowPosition: (point: unknown) => point,
    }),
    useUpdateNodeInternals: () => () => {},
    Handle: () => null,
    NodeResizer: () => null,
  };
});

const { ElementNode } = await import("./nodes");

type NodePropsArg = Parameters<typeof ElementNode>[0];

function props(overrides: Record<string, unknown> = {}) {
  return {
    id: "api",
    type: "element",
    selected: false,
    dragging: false,
    draggable: true,
    selectable: true,
    deletable: true,
    zIndex: 0,
    isConnectable: true,
    positionAbsoluteX: 0,
    positionAbsoluteY: 0,
    data: { label: "API Service", type: "application" },
    ...overrides,
  } as unknown as NodePropsArg;
}

const mounted: Array<() => void> = [];
afterEach(() => {
  while (mounted.length) mounted.pop()?.();
  document.body.replaceChildren();
});

function render(node: React.ReactElement) {
  const container = document.createElement("div");
  document.body.append(container);
  const root = createRoot(container);
  mounted.push(() => act(() => root.unmount()));
  act(() => root.render(node));
  return container;
}

function plate(container: HTMLElement) {
  const element = container.querySelector(".node");
  if (!element) throw new Error("node plate was not rendered");
  return element as HTMLElement;
}

function press(element: HTMLElement, key: string) {
  act(() => {
    element.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
  });
}

describe("canvas element keyboard access", () => {
  beforeEach(() => {
    setNodes.mockReset();
    setEdges.mockReset();
  });

  it("exposes each plate as a focusable control carrying its pressed state", () => {
    const container = render(<ElementNode {...props({ selected: true })} />);
    const element = plate(container);
    expect(element.getAttribute("role")).toBe("button");
    expect(element.getAttribute("tabindex")).toBe("0");
    expect(element.getAttribute("aria-pressed")).toBe("true");
    expect(element.getAttribute("aria-label")).toBe("application API Service");
  });

  it("selects itself and clears every edge on Enter", () => {
    const container = render(<ElementNode {...props()} />);
    press(plate(container), "Enter");

    expect(setNodes).toHaveBeenCalledTimes(1);
    expect(setEdges).toHaveBeenCalledTimes(1);

    // React Flow hands us an updater; the node itself must win and siblings lose.
    const updateNodes = setNodes.mock.calls[0]![0] as (
      nodes: Array<{ id: string; selected?: boolean }>,
    ) => Array<{ id: string; selected?: boolean }>;
    expect(
      updateNodes([
        { id: "api", selected: false },
        { id: "db", selected: true },
      ]),
    ).toEqual([
      { id: "api", selected: true },
      { id: "db", selected: false },
    ]);

    const updateEdges = setEdges.mock.calls[0]![0] as (
      edges: Array<{ id: string; selected?: boolean }>,
    ) => Array<{ id: string; selected?: boolean }>;
    expect(updateEdges([{ id: "flow-1", selected: true }])).toEqual([{ id: "flow-1", selected: false }]);
  });

  it("activates on Space as well", () => {
    const container = render(<ElementNode {...props()} />);
    press(plate(container), " ");
    expect(setNodes).toHaveBeenCalledTimes(1);
  });

  it("leaves unrelated keys alone so tabbing never hijacks selection", () => {
    const container = render(<ElementNode {...props()} />);
    press(plate(container), "Tab");
    press(plate(container), "a");
    press(plate(container), "ArrowDown");
    expect(setNodes).not.toHaveBeenCalled();
    expect(setEdges).not.toHaveBeenCalled();
  });

  it("keeps corner badges off a text annotation, which has no plate to badge", () => {
    const container = render(
      <ElementNode
        {...props({
          data: {
            label: "Assumption: rotate keys",
            type: "text",
            overlay: { count: 3, severity: "high" },
            issue: { count: 1, level: "error" },
          },
        })}
      />,
    );
    expect(container.querySelector(".node-mark")).toBeNull();
    expect(container.querySelector(".node-issue")).toBeNull();
    expect(container.querySelector(".kind")).toBeNull();
    expect(container.querySelector(".node-text")).not.toBeNull();
  });

  it("still badges a real component and makes its truncated name recoverable", () => {
    const container = render(
      <ElementNode
        {...props({
          data: {
            label: "Payments API",
            type: "api_endpoint",
            overlay: { count: 2, severity: "critical" },
            issue: { count: 1, level: "error" },
          },
        })}
      />,
    );
    expect(container.querySelector(".node-mark")?.textContent).toBe("2");
    expect(container.querySelector(".node-issue")?.textContent).toBe("1");
    expect(container.querySelector("strong")?.getAttribute("title")).toBe("Payments API");
  });
});
