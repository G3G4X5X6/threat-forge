import {
  addEdge,
  Background,
  Controls,
  MarkerType,
  MiniMap,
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
  applyFlagToElements,
  applyLayout,
  boundaryDepth,
  clickConnect,
  draftFlow,
  flowCrossesTrustBoundary,
  isElementPair,
  issuesBySubject,
  kitOf,
  linkedRecordsFor,
  membershipsFromGeometry,
  nextKit,
  nextStrideStep,
  overlayByElement,
  parseJsonObject,
  placeNestedZone,
  placeStampInZone,
  projectBoundaries,
  riskHeatByElement,
  stampDefaults,
  strideCoverage,
  strideWalk,
  type IssueMark,
  type ModelingKitId,
  type OverlayMark,
  type Rect,
  type StrideBucket,
  type ZoneStamp,
} from "./graph";
import { CanvasInspector, type Selection } from "./inspector";
import { nodeTypes } from "./nodes";

const ELEMENT_SIZE = { width: 180, height: 72 };
const BOUNDARY_SIZE = { width: 480, height: 280 };
type OverlayMode = "threats" | "risks" | "off";
type CanvasTool = "select" | "connect" | "pan";
type FlowEdgeData = { authentication_json?: string; encryption_json?: string };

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
  const focusIds = useUi((s) => s.focusIds);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const issues = useUi((s) => s.issues);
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
  const [tool, setTool] = useState<CanvasTool>("select");
  const [connectFrom, setConnectFrom] = useState<string | null>(null);
  const connectFromRef = useRef<string | null>(null);
  connectFromRef.current = connectFrom;
  const [kitId, setKitId] = useState<ModelingKitId>("web-api");
  const kit = kitOf(kitId);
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

  const issueMarks = useMemo(() => issuesBySubject(issues), [issues]);
  const strideById = useMemo(() => {
    const map = new Map<string, StrideBucket[]>();
    for (const el of arch.data?.elements ?? []) {
      map.set(el.id, strideCoverage(el.id, catalog));
    }
    for (const flow of arch.data?.flows ?? []) {
      map.set(flow.id, strideCoverage(flow.id, catalog));
    }
    return map;
  }, [arch.data, catalog]);

  const graphKey = arch.data
    ? [...arch.data.elements.map((e) => e.id), ...arch.data.boundaries.map((b) => b.id)].sort().join("|")
    : "";
  useEffect(() => {
    if (!arch.data) return;
    setNodes(spreadStacked(toNodes(arch.data, marks, issueMarks, focusIds, strideById)));
    setEdges(toEdges(arch.data, issueMarks));
  }, [arch.data, focusIds, issueMarks, marks, setEdges, setNodes, strideById]);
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

  useEffect(() => {
    if (focusIds.length === 0) return;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (focusIds.length === 1) {
      const id = focusIds[0]!;
      const node = getNodes().find((n) => n.id === id);
      const edge = getEdges().find((e) => e.id === id);
      if (node) setSelected({ kind: node.type === "boundary" ? "boundary" : "element", id });
      else if (edge) setSelected({ kind: "flow", id });
    } else {
      setSelected({ kind: "many", ids: focusIds });
    }
    void fitView({ nodes: focusIds.map((id) => ({ id })), padding: 0.28, duration: reduce ? 0 : 180 });
  }, [fitView, focusIds, getEdges, getNodes]);

  const save = useMutation({
    mutationFn: (body: Architecture) => client.saveArchitecture(modelId, toWrite(body)),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["architecture", modelId] }),
    onError: (err: Error) => toast(err.message),
  });

  const persist = useCallback(
    (nextNodes: Node[], nextEdges: Edge[], patch?: Partial<Architecture>) => {
      const current = archRef.current;
      if (locked || !current) return;
      const built = architectureFromGraph(nextNodes, nextEdges, current, patch);
      const graphHasZones = nextNodes.some((n) => n.type === "boundary");
      const next =
        built.boundaries.length === 0 && current.boundaries.length > 0 && !graphHasZones && patch?.boundaries === undefined
          ? { ...built, boundaries: current.boundaries, memberships: current.memberships }
          : built;
      save.mutate(next);
    },
    [locked, save],
  );

  const persistView = useCallback(() => {
    persist(getNodes(), getEdges());
  }, [getEdges, getNodes, persist]);

  const arrangeGraph = useCallback(() => {
    const current = archRef.current;
    if (locked || !current) return;
    const projected = architectureFromGraph(getNodes(), getEdges(), current);
    const laid = applyLayout(projected);
    const elById = new Map(laid.elements.map((el) => [el.id, el]));
    const bById = new Map(laid.boundaries.map((b) => [b.id, b]));
    const nextNodes = getNodes().map((n) => {
      if (n.type === "element") {
        const el = elById.get(n.id);
        return el ? { ...n, position: { x: el.position_x, y: el.position_y } } : n;
      }
      const boundary = bById.get(n.id);
      return boundary
        ? {
            ...n,
            position: { x: boundary.position_x, y: boundary.position_y },
            style: { ...n.style, width: boundary.width, height: boundary.height },
          }
        : n;
    });
    setNodes(nextNodes);
    persist(nextNodes, getEdges(), { elements: laid.elements });
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    window.requestAnimationFrame(() => {
      void fitView({ padding: 0.24, duration: reduce ? 0 : 180 });
    });
  }, [fitView, getEdges, getNodes, locked, persist, setNodes]);

  const walkStride = useCallback(() => {
    const current = archRef.current;
    if (!current) return;
    const walk = strideWalk(current.elements, catalog);
    const currentId = selected?.kind === "element" ? selected.id : null;
    const next = nextStrideStep(currentId, walk);
    if (!next) {
      toast("Stamp a process, API, or store first.");
      return;
    }
    setSelected({ kind: "element", id: next.id });
    setFocusIds([next.id]);
  }, [catalog, selected, setFocusIds, toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest("input, textarea, select")) return;
      if (e.key === "Escape") {
        setSelected(null);
        return;
      }
      if (e.shiftKey && (e.key === "w" || e.key === "W")) {
        e.preventDefault();
        walkStride();
        return;
      }
      if (locked) return;
      if (e.key === "v" || e.key === "V") {
        setTool("select");
        setConnectFrom(null);
      }
      if (e.key === "c" || e.key === "C") setTool("connect");
      if (e.key === "h" || e.key === "H") setTool("pan");
      if (e.shiftKey && (e.key === "a" || e.key === "A")) {
        e.preventDefault();
        arrangeGraph();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [arrangeGraph, locked, walkStride]);

  const commitDraft = useCallback(
    (draft: ReturnType<typeof draftFlow>) => {
      const id = `flow-${crypto.randomUUID()}`;
      const next = addEdge(
        {
          id,
          source: draft.source_id,
          target: draft.target_id,
          label: draft.protocol,
          data: {
            authentication_json: draft.authentication_json,
            encryption_json: draft.encryption_json,
          },
          markerEnd: arrow("#141c2b"),
        },
        getEdges(),
      ).map((edge) => ({ ...edge, selected: edge.id === id }));
      setNodes((nds) => nds.map((n) => ({ ...n, selected: false })));
      setEdges(next);
      setSelected({ kind: "flow", id });
      setConnectFrom(null);
      persist(getNodes(), next);
    },
    [getEdges, getNodes, persist, setEdges, setNodes],
  );

  const onConnect = useCallback(
    (c: Connection) => {
      if (locked || tool !== "connect") return;
      const currentNodes = getNodes();
      const source = currentNodes.find((n) => n.id === c.source);
      const target = currentNodes.find((n) => n.id === c.target);
      if (!isElementPair(source?.type, target?.type) || !c.source || !c.target) return;
      const sourceKind = String((source?.data as { type?: string } | undefined)?.type ?? "");
      const targetKind = String((target?.data as { type?: string } | undefined)?.type ?? "");
      commitDraft(draftFlow(c.source, c.target, sourceKind, targetKind));
    },
    [commitDraft, getNodes, locked, tool],
  );

  const onNodeClick = useCallback(
    (_: unknown, node: Node) => {
      if (locked || tool !== "connect" || node.type !== "element") return;
      const kinds = Object.fromEntries(
        getNodes()
          .filter((n) => n.type === "element")
          .map((n) => [n.id, String((n.data as { type?: string } | undefined)?.type ?? "")]),
      );
      const next = clickConnect(connectFromRef.current, node.id, kinds);
      setConnectFrom(next.pending);
      if (next.flow) commitDraft(next.flow);
    },
    [commitDraft, getNodes, locked, tool],
  );

  const addNode = (type: string, label: string) => {
    if (locked) return;
    const current = archRef.current;
    const id = crypto.randomUUID();
    const zones = getNodes().filter((n) => n.type === "boundary").map(nodeRect);
    const occupied = getNodes().filter((n) => n.type === "element").map(nodeRect);
    const preferred = selected?.kind === "boundary" ? selected.id : null;
    const position = placeStampInZone(zones, preferred, ELEMENT_SIZE, occupied);
    const node: Node = {
      id,
      type: "element",
      position,
      data: { label, type },
      zIndex: 10,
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

  const addBoundary = (zone: ZoneStamp) => {
    if (locked) return;
    const parents = getNodes().filter((n) => n.type === "boundary").map(nodeRect);
    const position = placeNestedZone(parents, { width: zone.width, height: zone.height }, parents);
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "boundary",
      position,
      style: { width: zone.width, height: zone.height, zIndex: parents.length, pointerEvents: "none" },
      data: { label: zone.label },
      zIndex: parents.length,
    };
    const next = [...getNodes(), node];
    setNodes(next);
    persist(next, getEdges());
  };

  const removeSelection = () => {
    if (locked || !selected) return;
    const ids = new Set(selected.kind === "many" ? selected.ids : [selected.id]);
    const nextNodes = getNodes().filter((n) => !ids.has(n.id));
    const nextEdges = getEdges().filter((e) => !ids.has(e.id) && !ids.has(e.source) && !ids.has(e.target));
    setNodes(nextNodes);
    setEdges(nextEdges);
    setSelected(null);
    persist(nextNodes, nextEdges, {
      boundaries: projectBoundaries(
        nextNodes
          .filter((n) => n.type === "boundary")
          .map((n) => {
            const rect = nodeRect(n);
            return {
              id: n.id,
              name: String((n.data as { label?: string }).label ?? ""),
              x: n.position.x,
              y: n.position.y,
              width: rect.width,
              height: rect.height,
            };
          }),
        archRef.current?.boundaries ?? [],
        { allowEmpty: true },
      ),
    });
  };

  if (arch.isError) {
    return <QueryError message={(arch.error as Error).message} onRetry={() => void arch.refetch()} />;
  }

  const model = arch.data;

  return (
    <div className="canvas-desk">
      <div className="palette" role="toolbar" aria-label="Architecture tools">
        <button
          className="btn"
          aria-pressed={tool === "select"}
          onClick={() => {
            setTool("select");
            setConnectFrom(null);
          }}
        >
          Select
        </button>
        <button className="btn" aria-pressed={tool === "connect"} disabled={locked} onClick={() => setTool("connect")}>
          {connectFrom ? "Click target" : "Connect"}
        </button>
        <button
          className="btn"
          aria-pressed={tool === "pan"}
          onClick={() => {
            setTool("pan");
            setConnectFrom(null);
          }}
        >
          Pan
        </button>
        <button className="btn" onClick={() => setKitId((id) => nextKit(id))}>
          {kit.label}
        </button>
        <p className="palette-method">{kit.method}</p>
        <span className="palette-rule" />
        {kit.stamps.map((stamp) => (
          <button key={stamp.type} className="btn" disabled={locked} onClick={() => addNode(stamp.type, stamp.label)}>
            {stamp.label}
          </button>
        ))}
        {kit.zones.map((zone) => (
          <button key={zone.label} className="btn" disabled={locked} onClick={() => addBoundary(zone)}>
            {zone.label}
          </button>
        ))}
        <span className="palette-rule" />
        <button className="btn" disabled={locked} onClick={arrangeGraph}>
          Arrange
        </button>
        <button className="btn" onClick={walkStride}>
          Next STRIDE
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
        <div className="canvas-wrap" data-tool={tool}>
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
            onNodeClick={onNodeClick}
            isValidConnection={(conn) => {
              const current = getNodes();
              const source = current.find((n) => n.id === conn.source);
              const target = current.find((n) => n.id === conn.target);
              return isElementPair(source?.type, target?.type) && conn.source !== conn.target;
            }}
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
            onSelectionChange={({ nodes: selectedNodes, edges: selectedEdges }) => {
              const picked: Array<{ kind: "element" | "boundary" | "flow"; id: string }> = [
                ...selectedNodes.map((n) => ({
                  kind: (n.type === "boundary" ? "boundary" : "element") as "boundary" | "element",
                  id: n.id,
                })),
                ...selectedEdges.map((e) => ({ kind: "flow" as const, id: e.id })),
              ];
              if (picked.length === 0) setSelected(null);
              else if (picked.length === 1) setSelected(picked[0]!);
              else setSelected({ kind: "many", ids: picked.map((row) => row.id) });
            }}
            onPaneClick={() => {
              setSelected(null);
              setFocusIds([]);
              setConnectFrom(null);
            }}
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
            selectionOnDrag={tool === "select"}
            panOnDrag={tool === "pan" ? true : [1, 2]}
            multiSelectionKeyCode="Shift"
            nodesDraggable={!locked && tool !== "connect"}
            nodesConnectable={!locked && tool === "connect"}
            elementsSelectable
            fitView
            proOptions={{ hideAttribution: true }}
          >
            <Controls />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => (node.type === "boundary" ? "#1d585c" : "#141c2b")}
              maskColor="rgba(247, 243, 234, 0.72)"
            />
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
          linked={selected && selected.kind !== "many" ? linkedRecordsFor(selected.id, catalog) : []}
          stride={
            selected && (selected.kind === "element" || selected.kind === "flow")
              ? (strideById.get(selected.id) ?? [])
              : []
          }
          onJump={(row) => {
            setSelectedId(row.id);
            setTab(row.tab);
          }}
          onDelete={removeSelection}
          onBulkFlag={(ids, path, value) => {
            const current = architectureFromGraph(getNodes(), getEdges(), model);
            persist(getNodes(), getEdges(), { elements: applyFlagToElements(current.elements, ids, path, value) });
          }}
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
            const nextEdges = getEdges().map((e) =>
              e.id === id
                ? {
                    ...e,
                    label: patch.protocol,
                    data: {
                      authentication_json: patch.authentication_json,
                      encryption_json: patch.encryption_json,
                    },
                  }
                : e,
            );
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
  const graphZones = nextNodes
    .filter((n) => n.type === "boundary")
    .map((n) => {
      const rect = nodeRect(n);
      return {
        id: n.id,
        name: String((n.data as { label?: string }).label ?? ""),
        x: n.position.x,
        y: n.position.y,
        width: rect.width,
        height: rect.height,
      };
    });
  const boundaries =
    graphZones.length > 0
      ? projectBoundaries(graphZones, current.boundaries)
      : (patch?.boundaries ?? projectBoundaries([], current.boundaries));
  const boundaryRects = boundaries.map((b) => ({
    id: b.id,
    x: b.position_x,
    y: b.position_y,
    width: b.width,
    height: b.height,
  }));
  const memberships = membershipsFromGeometry(elements.map(elementRect), boundaryRects);
  const markCrossing = (flow: Architecture["flows"][number]) => {
    const properties = parseJsonObject(flow.properties_json);
    properties.crosses_trust_boundary = flowCrossesTrustBoundary(flow.source_id, flow.target_id, memberships);
    return { ...flow, properties_json: JSON.stringify(properties) };
  };
  const flows = (patch?.flows ?? nextEdges.map((e) => {
    const prev = current.flows.find((f) => f.id === e.id);
    const data = (e.data ?? {}) as FlowEdgeData;
    const draft = draftFlow(e.source, e.target);
    return {
      id: e.id,
      source_id: e.source,
      target_id: e.target,
      name: prev?.name,
      protocol: String(e.label ?? prev?.protocol ?? draft.protocol),
      authentication_json: data.authentication_json ?? prev?.authentication_json ?? draft.authentication_json,
      encryption_json: data.encryption_json ?? prev?.encryption_json ?? draft.encryption_json,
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

function toNodes(
  arch: Architecture,
  marks: Map<string, OverlayMark>,
  issueMarks: Map<string, IssueMark>,
  focusIds: string[],
  strideById: Map<string, StrideBucket[]>,
): Node[] {
  const focused = new Set(focusIds);
  const boundaries: Node[] = arch.boundaries.map((b) => {
    const depth = boundaryDepth(b.id, arch.boundaries);
    return {
      id: b.id,
      type: "boundary",
      position: { x: b.position_x, y: b.position_y },
      style: { width: b.width, height: b.height, zIndex: depth, pointerEvents: "none" },
      data: { label: b.name },
      selectable: true,
      selected: focused.has(b.id),
      zIndex: depth,
    };
  });
  const elements: Node[] = arch.elements.map((el) => ({
    id: el.id,
    type: "element",
    position: { x: el.position_x, y: el.position_y },
    data: {
      label: el.name,
      type: el.type,
      overlay: marks.get(el.id),
      issue: issueMarks.get(el.id),
      focused: focused.has(el.id),
      stride: strideById.get(el.id),
    },
    zIndex: 10,
    selected: focused.has(el.id),
  }));
  return [...boundaries, ...elements];
}

function toEdges(arch: Architecture, issueMarks: Map<string, IssueMark>): Edge[] {
  return arch.flows.map((f) => {
    const crosses = Boolean(parseJsonObject(f.properties_json).crosses_trust_boundary);
    const issue = issueMarks.get(f.id);
    const color = issue?.level === "error" ? "#6f2a1f" : crosses ? "#6f2a1f" : "#141c2b";
    return {
      id: f.id,
      source: f.source_id,
      target: f.target_id,
      label: f.protocol ?? undefined,
      className: [crosses ? "flow-crossing" : "", issue ? "flow-issue" : ""].filter(Boolean).join(" ") || undefined,
      markerEnd: arrow(color),
      style: { stroke: color, strokeDasharray: crosses ? "6 4" : undefined },
      data: { authentication_json: f.authentication_json, encryption_json: f.encryption_json },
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
