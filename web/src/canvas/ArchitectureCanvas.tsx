import {
  addEdge,
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
  type Connection,
  type Edge,
  type Node,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { client, toWrite, type Architecture } from "../api";

const TYPES = ["external_entity", "process", "service", "microservice", "application", "data_store", "queue", "api_endpoint"];

function ElementNode({ data }: { data: { label: string; type: string } }) {
  return (
    <div className={`node ${data.type}`}>
      <Handle type="target" position={Position.Left} />
      <div className="muted">{data.type}</div>
      <strong>{data.label}</strong>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

const nodeTypes = { element: ElementNode } satisfies NodeTypes;

export default function ArchitectureCanvas({ modelId, locked }: { modelId: string; locked: boolean }) {
  const qc = useQueryClient();
  const arch = useQuery({ queryKey: ["architecture", modelId], queryFn: () => client.architecture(modelId) });
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    if (!arch.data) return;
    setNodes(toNodes(arch.data));
    setEdges(toEdges(arch.data));
  }, [arch.data, setEdges, setNodes]);

  const save = useMutation({
    mutationFn: (body: Architecture) => client.saveArchitecture(modelId, toWrite(body)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["architecture", modelId] }),
  });

  const persist = useCallback(
    (nextNodes: Node[], nextEdges: Edge[]) => {
      if (locked || !arch.data) return;
      const current = arch.data;
      const byId = new Map(current.elements.map((e) => [e.id, e]));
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
          encryption_json: prev?.encryption_json ?? "{\"enabled\":true}",
          properties_json: prev?.properties_json ?? "{}",
        };
      });
      save.mutate({ ...current, elements, flows });
    },
    [arch.data, locked, save],
  );

  const onConnect = useCallback(
    (c: Connection) => {
      if (locked) return;
      setEdges((eds) => {
        const next = addEdge({ ...c, id: `flow-${crypto.randomUUID()}` }, eds);
        persist(nodes, next);
        return next;
      });
    },
    [locked, nodes, persist, setEdges],
  );

  const addNode = (type: string) => {
    if (locked) return;
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "element",
      position: { x: 80 + nodes.length * 24, y: 80 + nodes.length * 16 },
      data: { label: type.replace("_", " "), type },
    };
    const next = [...nodes, node];
    setNodes(next);
    persist(next, edges);
  };

  const selectedEl = useMemo(
    () => arch.data?.elements.find((e) => e.id === selected),
    [arch.data, selected],
  );

  return (
    <div className="workspace-body">
      <div>
        <div className="palette">
          {TYPES.map((t) => (
            <button key={t} disabled={locked} onClick={() => addNode(t)}>
              {t}
            </button>
          ))}
        </div>
        <div className="canvas-wrap" style={{ height: "calc(100vh - 170px)" }}>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            onNodeDragStop={(_, _node, nds) => persist(nds, edges)}
            onNodeClick={(_, n) => setSelected(n.id)}
            fitView
          >
            <MiniMap />
            <Controls />
            <Background />
          </ReactFlow>
        </div>
      </div>
      <aside className="side">
        <div className="muted">Properties</div>
        {selectedEl ? (
          <ElementEditor
            locked={locked}
            element={selectedEl}
            onChange={(properties_json, name) => {
              if (!arch.data) return;
              const elements = arch.data.elements.map((el) =>
                el.id === selectedEl.id ? { ...el, properties_json, name } : el,
              );
              persist(
                nodes.map((n) => (n.id === selectedEl.id ? { ...n, data: { ...n.data, label: name } } : n)),
                edges,
              );
              save.mutate({ ...arch.data, elements });
            }}
          />
        ) : (
          <div className="muted">Select a node. Canvas is a projection of the canonical model.</div>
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
      <label className="muted">Name</label>
      <input disabled={locked} value={name} onChange={(e) => setName(e.target.value)} onBlur={() => onChange(props, name)} />
      <label className="muted">Properties JSON</label>
      <textarea disabled={locked} rows={10} value={props} onChange={(e) => setProps(e.target.value)} onBlur={() => onChange(props, name)} />
    </>
  );
}

function toNodes(arch: Architecture): Node[] {
  return arch.elements.map((el) => ({
    id: el.id,
    type: "element",
    position: { x: el.position_x, y: el.position_y },
    data: { label: el.name, type: el.type },
  }));
}

function toEdges(arch: Architecture): Edge[] {
  return arch.flows.map((f) => ({
    id: f.id,
    source: f.source_id,
    target: f.target_id,
    label: f.protocol ?? undefined,
  }));
}
