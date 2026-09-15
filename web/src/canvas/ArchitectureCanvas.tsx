import {
  addEdge,
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { client, toWrite, type Architecture } from "../api";
import QueryError from "../components/QueryError";
import { useUi } from "../store";
import {
  applyBoundaryDelta,
  flowCrossesTrustBoundary,
  linkedRecordsFor,
  membershipsFromGeometry,
  nestedParentId,
  overlayByElement,
  parseJsonObject,
  riskHeatByElement,
  stampDefaults,
  type OverlayMark,
  type Rect,
} from "./graph";
import { CanvasInspector, type Selection } from "./inspector";
import { nodeTypes } from "./nodes";

const STAMPS = [
  { type: "external_entity", label: "Internet" },
  { type: "process", label: "Process" },
  { type: "service", label: "Service" },
  { type: "microservice", label: "Microservice" },
  { type: "application", label: "Application" },
  { type: "data_store", label: "Store" },
  { type: "queue", label: "Queue" },
  { type: "api_endpoint", label: "API" },
];

const ELEMENT_SIZE = { width: 180, height: 72 };
const BOUNDARY_SIZE = { width: 480, height: 280 };
type OverlayMode = "threats" | "risks" | "off";

export default function ArchitectureCanvas({ modelId, locked }: { modelId: string; locked: boolean }) {
  return (
    <ReactFlowProvider>
      <CanvasInner modelId={modelId} locked={locked} />
    </ReactFlowProvider>
  );
}

function CanvasInner({ modelId, locked }: { modelId: string; locked: boolean }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const { fitView, getNodes, getEdges } = useReactFlow();
  const arch = useQuery({ queryKey: ["architecture", modelId], queryFn: () => client.architecture(modelId) });
  const candidates = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({ queryKey: ["scenarios", modelId], queryFn: () => client.scenarios(modelId) });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [selected, setSelected] = useState<Selection | null>(null);
  const [overlayMode, setOverlayMode] = useState<OverlayMode>("threats");
  const archRef = useRef(arch.data);
  archRef.current = arch.data;
  const dragStart = useRef<{ id: string; x: number; y: number; members: Node[] } | null>(null);

  const catalog = useMemo(
    () => ({
      candidates: candidates.data ?? [],
      threats: threats.data ?? [],
      scenarios: scenarios.data ?? [],
      risks: risks.data ?? [],
      controls: controls.data ?? [],
    }),
    [candidates.data, controls.data, risks.data, scenarios.data, threats.data],
  );

  const marks = useMemo(() => {
    if (overlayMode === "off") return new Map<string, OverlayMark>();
    if (overlayMode === "risks") {
      return riskHeatByElement(
        (threats.data ?? []).map((row) => ({
          id: String(row.id),
          affected_element_ids_json: row.affected_element_ids_json,
        })),
        risks.data ?? [],
      );
    }
    const threatRows = (threats.data ?? []).map((row) => ({
      status: String(row.status ?? "open"),
      severity: String(row.severity ?? "medium"),
      affected_element_ids_json: String(row.affected_element_ids_json ?? "[]"),
    }));
    return overlayByElement([...(candidates.data ?? []), ...threatRows]);
  }, [candidates.data, overlayMode, risks.data, threats.data]);

  const graphKey = arch.data
    ? [...arch.data.elements.map((e) => e.id), ...arch.data.boundaries.map((b) => b.id)].sort().join("|")
    : "";
  useEffect(() => {
    if (!arch.data) return;
    setNodes(spreadStacked(toNodes(arch.data, marks)));
    setEdges(toEdges(arch.data));
  }, [arch.data, marks, setEdges, setNodes]);
  useEffect(() => {
    if (!graphKey) return;
    setSelected(null);
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const frame = window.requestAnimationFrame(() => {
      window.requestAnimationFrame(() => {
        void fitView({ padding: 0.24, duration: reduce ? 0 : 180 });
      });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [fitView, graphKey]);

  const save = useMutation({
    mutationFn: (body: Architecture) => client.saveArchitecture(modelId, toWrite(body)),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["architecture", modelId] }),
    onError: (err: Error) => toast(err.message),
  });

  const persist = useCallback(
    (nextNodes: Node[], nextEdges: Edge[], patch?: Partial<Architecture>) => {
      const current = archRef.current;
      if (locked || !current) return;
      save.mutate(architectureFromGraph(nextNodes, nextEdges, current, patch));
    },
    [locked, save],
  );

  const persistView = useCallback(() => {
    persist(getNodes(), getEdges());
  }, [getEdges, getNodes, persist]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const target = e.target as HTMLElement | null;
      if (target?.closest("input, textarea, select")) return;
      setSelected(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const onConnect = useCallback(
    (c: Connection) => {
      if (locked) return;
      const next = addEdge(
        {
          ...c,
          id: `flow-${crypto.randomUUID()}`,
          label: "HTTPS",
          markerEnd: arrow("#141c2b"),
        },
        getEdges(),
      );
      setEdges(next);
      persist(getNodes(), next);
    },
    [getEdges, getNodes, locked, persist, setEdges],
  );

  const addNode = (type: string, label: string) => {
    if (locked) return;
    const current = archRef.current;
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "element",
      position: { x: 80 + getNodes().length * 28, y: 90 + getNodes().length * 18 },
      data: { label, type },
      zIndex: 1,
    };
    const next = [...getNodes(), node];
    setNodes(next);
    if (!current) return;
    const projected = architectureFromGraph(next, getEdges(), current);
    persist(next, getEdges(), {
      elements: projected.elements.map((el) =>
        el.id === id ? { ...el, properties_json: stampDefaults(type) } : el,
      ),
    });
  };

  const addBoundary = () => {
    if (locked) return;
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "boundary",
      position: { x: 36, y: 36 },
      style: { width: BOUNDARY_SIZE.width, height: BOUNDARY_SIZE.height, zIndex: 0 },
      data: { label: "Trust boundary" },
    };
    const next = [...getNodes(), node];
    setNodes(next);
    persist(next, getEdges());
  };

  const removeSelection = () => {
    if (locked || !selected) return;
    const nextNodes = getNodes().filter((n) => n.id !== selected.id);
    const nextEdges = getEdges().filter((e) => e.id !== selected.id && e.source !== selected.id && e.target !== selected.id);
    setNodes(nextNodes);
    setEdges(nextEdges);
    setSelected(null);
    persist(nextNodes, nextEdges);
  };

  if (arch.isError) {
    return <QueryError message={(arch.error as Error).message} onRetry={() => void arch.refetch()} />;
  }

  const model = arch.data;

  return (
    <div className="canvas-desk">
      <div className="palette" role="toolbar" aria-label="Architecture stamps">
        {STAMPS.map((stamp) => (
          <button key={stamp.type} className="btn" disabled={locked} onClick={() => addNode(stamp.type, stamp.label)}>
            {stamp.label}
          </button>
        ))}
        <button className="btn" disabled={locked} onClick={addBoundary}>
          Trust
        </button>
        <button
          className="btn"
          aria-pressed={overlayMode !== "off"}
          onClick={() =>
            setOverlayMode((mode) => (mode === "threats" ? "risks" : mode === "risks" ? "off" : "threats"))
          }
        >
          {overlayMode === "threats" ? "Threats" : overlayMode === "risks" ? "Risk heat" : "Marks off"}
        </button>
      </div>
      <div className="canvas-stage">
        {arch.isLoading && <div className="busy canvas-empty">Loading architecture…</div>}
        {!arch.isLoading && nodes.length === 0 && (
          <p className="canvas-empty display">Place a process, store, or trust boundary on the sheet.</p>
        )}
        <div className="canvas-wrap">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={(changes) => {
              onNodesChange(changes);
              if (changes.some((change) => change.type === "dimensions" && change.resizing === false)) {
                persistView();
              }
            }}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            onNodeDragStart={(_, node) => {
              dragStart.current = { id: node.id, x: node.position.x, y: node.position.y, members: getNodes() };
            }}
            onNodeDrag={(_, node) => {
              const start = dragStart.current;
              if (!start || start.id !== node.id || node.type !== "boundary") return;
              const dx = node.position.x - start.x;
              const dy = node.position.y - start.y;
              const memberships = membershipsFromGeometry(
                start.members.filter((n) => n.type === "element").map(nodeRect),
                start.members.filter((n) => n.type === "boundary").map(nodeRect),
              );
              const moved = applyBoundaryDelta(
                start.members.filter((n) => n.type === "element").map((n) => ({ id: n.id, x: n.position.x, y: n.position.y })),
                memberships,
                node.id,
                dx,
                dy,
              );
              const byId = new Map(moved.map((el) => [el.id, el]));
              setNodes((nds) =>
                nds.map((n) => {
                  const next = byId.get(n.id);
                  return next ? { ...n, position: { x: next.x, y: next.y } } : n;
                }),
              );
            }}
            onNodeDragStop={() => persistView()}
            onNodeClick={(_, n) => setSelected({ kind: n.type === "boundary" ? "boundary" : "element", id: n.id })}
            onEdgeClick={(_, e) => setSelected({ kind: "flow", id: e.id })}
            onPaneClick={() => setSelected(null)}
            onNodesDelete={(deleted) => {
              const ids = new Set(deleted.map((n) => n.id));
              persist(
                getNodes().filter((n) => !ids.has(n.id)),
                getEdges().filter((e) => !ids.has(e.source) && !ids.has(e.target)),
              );
              setSelected(null);
            }}
            onEdgesDelete={(deleted) => {
              const ids = new Set(deleted.map((e) => e.id));
              persist(
                getNodes(),
                getEdges().filter((e) => !ids.has(e.id)),
              );
              setSelected(null);
            }}
            deleteKeyCode={locked ? null : ["Backspace", "Delete"]}
            nodesDraggable={!locked}
            nodesConnectable={!locked}
            elementsSelectable
            fitView
            proOptions={{ hideAttribution: true }}
          >
            <Controls />
            <Background color="#aeb8c4" gap={20} size={1} />
          </ReactFlow>
        </div>
      </div>
      {model ? (
        <CanvasInspector
          arch={model}
          projection={architectureFromGraph(nodes, edges, model)}
          locked={locked}
          selection={selected}
          linked={selected ? linkedRecordsFor(selected.id, catalog) : []}
          onJump={(row) => {
            setSelectedId(row.id);
            setTab(row.tab);
          }}
          onDelete={removeSelection}
          onElement={(id, patch) => {
            const current = architectureFromGraph(getNodes(), getEdges(), model);
            const elements = current.elements.map((el) => (el.id === id ? { ...el, ...patch } : el));
            const nextNodes = getNodes().map((n) =>
              n.id === id ? { ...n, data: { ...n.data, label: patch.name } } : n,
            );
            setNodes(nextNodes);
            persist(nextNodes, getEdges(), { elements });
          }}
          onFlow={(id, patch) => {
            const current = architectureFromGraph(getNodes(), getEdges(), model);
            const flows = current.flows.map((f) => (f.id === id ? { ...f, ...patch } : f));
            const nextEdges = getEdges().map((e) => (e.id === id ? { ...e, label: patch.protocol } : e));
            setEdges(nextEdges);
            persist(getNodes(), nextEdges, { flows });
          }}
          onBoundary={(id, name) => {
            const nextNodes = getNodes().map((n) => (n.id === id ? { ...n, data: { ...n.data, label: name } } : n));
            setNodes(nextNodes);
            persist(nextNodes, getEdges());
          }}
        />
      ) : (
        <aside className="inspector">
          <div className="kicker">Selection</div>
          <div className="empty">Select a component, flow, or trust boundary.</div>
        </aside>
      )}
    </div>
  );
}

function architectureFromGraph(
  nextNodes: Node[],
  nextEdges: Edge[],
  current: Architecture,
  patch?: Partial<Architecture>,
): Architecture {
  const byId = new Map((patch?.elements ?? current.elements).map((e) => [e.id, e]));
  const elements = nextNodes
    .filter((n) => n.type === "element")
    .map((n) => {
      const prev = byId.get(n.id);
      const rect = nodeRect(n);
      return {
        id: n.id,
        type: String((n.data as { type?: string }).type ?? prev?.type ?? "process"),
        subtype: prev?.subtype,
        name: String((n.data as { label?: string }).label ?? prev?.name ?? n.id),
        description: prev?.description,
        position_x: n.position.x,
        position_y: n.position.y,
        width: rect.width,
        height: rect.height,
        tags_json: prev?.tags_json ?? "[]",
        properties_json: prev?.properties_json ?? "{}",
      };
    });
  const boundaryRects = nextNodes.filter((n) => n.type === "boundary").map(nodeRect);
  const boundaries = nextNodes
    .filter((n) => n.type === "boundary")
    .map((n) => {
      const prev = current.boundaries.find((b) => b.id === n.id);
      const rect = nodeRect(n);
      return {
        id: n.id,
        name: String((n.data as { label?: string }).label ?? prev?.name ?? "Trust boundary"),
        parent_id: nestedParentId(rect, boundaryRects),
        position_x: n.position.x,
        position_y: n.position.y,
        width: rect.width,
        height: rect.height,
      };
    });
  const memberships = membershipsFromGeometry(elements.map(elementRect), boundaryRects);
  const markCrossing = (flow: Architecture["flows"][number]) => {
    const properties = parseJsonObject(flow.properties_json);
    properties.crosses_trust_boundary = flowCrossesTrustBoundary(flow.source_id, flow.target_id, memberships);
    return { ...flow, properties_json: JSON.stringify(properties) };
  };
  const flows = (patch?.flows ?? nextEdges.map((e) => {
    const prev = current.flows.find((f) => f.id === e.id);
    return {
      id: e.id,
      source_id: e.source,
      target_id: e.target,
      name: prev?.name,
      protocol: String(e.label ?? prev?.protocol ?? "HTTPS"),
      authentication_json: prev?.authentication_json ?? "{}",
      encryption_json: prev?.encryption_json ?? '{"enabled":true}',
      properties_json: prev?.properties_json ?? "{}",
    };
  })).map(markCrossing);
  return {
    ...current,
    ...patch,
    elements: patch?.elements ?? elements,
    flows,
    boundaries,
    memberships,
  };
}

function toNodes(arch: Architecture, marks: Map<string, OverlayMark>): Node[] {
  const boundaries: Node[] = arch.boundaries.map((b) => ({
    id: b.id,
    type: "boundary",
    position: { x: b.position_x, y: b.position_y },
    style: { width: b.width, height: b.height, zIndex: 0 },
    data: { label: b.name },
    selectable: true,
  }));
  const elements: Node[] = arch.elements.map((el) => ({
    id: el.id,
    type: "element",
    position: { x: el.position_x, y: el.position_y },
    data: { label: el.name, type: el.type, overlay: marks.get(el.id) },
    zIndex: 1,
  }));
  return [...boundaries, ...elements];
}

function toEdges(arch: Architecture): Edge[] {
  return arch.flows.map((f) => {
    const crosses = Boolean(parseJsonObject(f.properties_json).crosses_trust_boundary);
    const color = crosses ? "#6f2a1f" : "#141c2b";
    return {
      id: f.id,
      source: f.source_id,
      target: f.target_id,
      label: f.protocol ?? undefined,
      className: crosses ? "flow-crossing" : undefined,
      markerEnd: arrow(color),
      style: { stroke: color, strokeDasharray: crosses ? "6 4" : undefined },
    };
  });
}

function arrow(color: string) {
  return { type: MarkerType.ArrowClosed, width: 16, height: 16, color };
}

function nodeRect(node: Node): Rect {
  const isBoundary = node.type === "boundary";
  return {
    id: node.id,
    x: node.position.x,
    y: node.position.y,
    width: Number(node.measured?.width ?? node.style?.width ?? (isBoundary ? BOUNDARY_SIZE.width : ELEMENT_SIZE.width)),
    height: Number(
      node.measured?.height ?? node.style?.height ?? (isBoundary ? BOUNDARY_SIZE.height : ELEMENT_SIZE.height),
    ),
  };
}

function elementRect(el: Architecture["elements"][number]): Rect {
  return { id: el.id, x: el.position_x, y: el.position_y, width: el.width, height: el.height };
}

function spreadStacked(nodes: Node[]): Node[] {
  const seen = new Map<string, number>();
  return nodes.map((n) => {
    if (n.type !== "element") return n;
    const key = `${Math.round(n.position.x)},${Math.round(n.position.y)}`;
    const count = seen.get(key) ?? 0;
    seen.set(key, count + 1);
    if (count === 0) return n;
    return { ...n, position: { x: n.position.x + count * 220, y: n.position.y } };
  });
}
