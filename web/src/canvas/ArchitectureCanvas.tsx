import {
  addEdge,
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { client, toWrite, type Architecture } from "../api";
import QueryError from "../components/QueryError";
import { useUi } from "../store";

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

function ElementNode({ data }: { data: { label: string; type: string } }) {
  return (
    <div className={`node ${data.type}`}>
      <Handle type="target" position={Position.Left} />
      <div className="kind">{data.type.replaceAll("_", " ")}</div>
      <strong>{data.label}</strong>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

function BoundaryNode({ data }: { data: { label: string } }) {
  return <div className="boundary-node">{data.label}</div>;
}

const nodeTypes = { element: ElementNode, boundary: BoundaryNode } satisfies NodeTypes;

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
  const { fitView } = useReactFlow();
  const arch = useQuery({ queryKey: ["architecture", modelId], queryFn: () => client.architecture(modelId) });
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const archRef = useRef(arch.data);
  archRef.current = arch.data;

  const graphKey = arch.data
    ? [...arch.data.elements.map((e) => e.id), ...arch.data.boundaries.map((b) => b.id)].sort().join("|")
    : "";
  useEffect(() => {
    if (!arch.data) return;
    setNodes(spreadStacked(toNodes(arch.data)));
    setEdges(toEdges(arch.data));
  }, [arch.data, setEdges, setNodes]);
  useEffect(() => {
    if (!graphKey) return;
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
      const byId = new Map((patch?.elements ?? current.elements).map((e) => [e.id, e]));
      const elements = nextNodes
        .filter((n) => n.type === "element")
        .map((n) => {
          const prev = byId.get(n.id);
          return {
            id: n.id,
            type: String((n.data as { type?: string }).type ?? prev?.type ?? "process"),
            subtype: prev?.subtype,
            name: String((n.data as { label?: string }).label ?? prev?.name ?? n.id),
            description: prev?.description,
            position_x: n.position.x,
            position_y: n.position.y,
            width: prev?.width ?? 180,
            height: prev?.height ?? 72,
            tags_json: prev?.tags_json ?? "[]",
            properties_json: prev?.properties_json ?? "{}",
          };
        });
      const flows = nextEdges.map((e) => {
        const prev = current.flows.find((f) => f.id === e.id);
        return {
          id: e.id,
          source_id: e.source,
          target_id: e.target,
          name: prev?.name,
          protocol: prev?.protocol ?? "HTTPS",
          authentication_json: prev?.authentication_json ?? "{}",
          encryption_json: prev?.encryption_json ?? '{"enabled":true}',
          properties_json: prev?.properties_json ?? "{}",
        };
      });
      const boundaries = nextNodes
        .filter((n) => n.type === "boundary")
        .map((n) => {
          const prev = current.boundaries.find((b) => b.id === n.id);
          return {
            id: n.id,
            name: String((n.data as { label?: string }).label ?? prev?.name ?? "Trust boundary"),
            parent_id: prev?.parent_id,
            position_x: n.position.x,
            position_y: n.position.y,
            width: Number(n.style?.width ?? prev?.width ?? 480),
            height: Number(n.style?.height ?? prev?.height ?? 280),
          };
        });
      save.mutate({
        ...current,
        ...patch,
        elements,
        flows,
        boundaries: boundaries.length ? boundaries : current.boundaries,
      });
    },
    [locked, save],
  );

  const onConnect = useCallback(
    (c: Connection) => {
      if (locked) return;
      setEdges((eds) => {
        const next = addEdge({ ...c, id: `flow-${crypto.randomUUID()}`, label: "HTTPS" }, eds);
        persist(nodes, next);
        return next;
      });
    },
    [locked, nodes, persist, setEdges],
  );

  const addNode = (type: string, label: string) => {
    if (locked) return;
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "element",
      position: { x: 80 + nodes.length * 28, y: 90 + nodes.length * 18 },
      data: { label, type },
    };
    const next = [...nodes, node];
    setNodes(next);
    persist(next, edges);
  };

  const addBoundary = () => {
    if (locked) return;
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "boundary",
      position: { x: 36, y: 36 },
      style: { width: 480, height: 280, zIndex: 0 },
      data: { label: "Trust boundary" },
    };
    const next = [...nodes, node];
    setNodes(next);
    persist(next, edges);
  };

  const selectedEl = useMemo(
    () => arch.data?.elements.find((e) => e.id === selected),
    [arch.data, selected],
  );

  if (arch.isError) {
    return <QueryError message={(arch.error as Error).message} onRetry={() => void arch.refetch()} />;
  }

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
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            onNodeDragStop={(_, _node, nds) => persist(nds, edges)}
            onNodeClick={(_, n) => setSelected(n.id)}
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
      <aside className="inspector">
        <div className="kicker">Selected component</div>
        {selectedEl ? (
          <ElementEditor
            locked={locked}
            element={selectedEl}
            onChange={(properties_json, name) => {
              const current = archRef.current;
              if (!current) return;
              const elements = current.elements.map((el) =>
                el.id === selectedEl.id ? { ...el, properties_json, name } : el,
              );
              const nextNodes = nodes.map((n) =>
                n.id === selectedEl.id ? { ...n, data: { ...n.data, label: name } } : n,
              );
              setNodes(nextNodes);
              persist(nextNodes, edges, { elements });
            }}
          />
        ) : (
          <div className="empty">Select a component to edit its name and rule inputs.</div>
        )}
      </aside>
    </div>
  );
}

function ElementEditor({
  element,
  locked,
  onChange,
}: {
  element: Architecture["elements"][number];
  locked: boolean;
  onChange: (propertiesJson: string, name: string) => void;
}) {
  const [name, setName] = useState(element.name);
  const [props, setProps] = useState(element.properties_json);
  useEffect(() => {
    setName(element.name);
    setProps(element.properties_json);
  }, [element]);
  return (
    <>
      <label className="field">
        <span>Name</span>
        <input disabled={locked} value={name} onChange={(e) => setName(e.target.value)} onBlur={() => onChange(props, name)} />
      </label>
      <label className="field">
        <span>Properties (rule inputs)</span>
        <textarea disabled={locked} rows={10} value={props} onChange={(e) => setProps(e.target.value)} onBlur={() => onChange(props, name)} />
      </label>
    </>
  );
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

function toNodes(arch: Architecture): Node[] {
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
    data: { label: el.name, type: el.type },
    zIndex: 1,
  }));
  return [...boundaries, ...elements];
}

function toEdges(arch: Architecture): Edge[] {
  return arch.flows.map((f) => ({
    id: f.id,
    source: f.source_id,
    target: f.target_id,
    label: f.protocol ?? undefined,
    style: { stroke: "#1a2740" },
  }));
}
