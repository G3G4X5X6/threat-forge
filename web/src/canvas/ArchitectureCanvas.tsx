import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import {
  addEdge,
  Background,
  ConnectionMode,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type Edge,
  type FinalConnectionState,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { client, toWrite, type Architecture } from "../api";
import QueryError from "../components/QueryError";
import { downloadBlob } from "../lib/copy";
import { useUi } from "../store";
import { cloneFragment, fragmentFromSelection, type CanvasFragment } from "./clipboard";
import { edgeTypes, flowMarker, FlowConnectionLine } from "./edges";
import { classifyCanvasHotkey } from "./hotkeys";
import {
  architecturesEqual,
  createHistory,
  pushHistory,
  redoHistory,
  undoHistory,
  type HistoryStacks,
} from "./history";
import {
  applyBoundaryDelta,
  applyFlagToElements,
  applyLayout,
  architectureFromGraph,
  boundaryDepth,
  clickConnect,
  draftFlow,
  GRID_SIZE,
  defaultLineBoundaryPoints,
  isLineBoundary,
  normalizeLinePoints,
  parseJsonObject,
  graphNodeRect,
  handlesFacingRects,
  flowHandlesFromDrop,
  isElementPair,
  isFlowStamp,
  issuesBySubject,
  kitFromProfile,
  kitOf,
  kits,
  linkedRecordsFor,
  membershipsFromGeometry,
  overlayByElement,
  placeNestedZone,
  placeStampInZone,
  resolveStampPosition,
  shouldFitCanvas,
  sharedStamps,
  snapFlowPoint,
  projectBoundaries,
  projectFlows,
  riskHeatByElement,
  stampDefaults,
  stampSizeFor,
  strideCoverage,
  strideWalk,
  nextStrideStep,
  type IssueMark,
  type ModelingKitId,
  type OverlayMark,
  type StrideBucket,
  type ZoneStamp,
} from "./graph";
import {
  CanvasInspector,
  sameSelection,
  selectionFromPicked,
  type Selection,
} from "./inspector";
import { CanvasSheetProvider, connectPointerLastRef, connectStartRef, endpointDragRef } from "./canvas-context";
import { nodeTypes, StampGlyph, ZoneGlyph } from "./nodes";
import { canvasWrapAtPoint, createStampClickGate, movementStartsPlace } from "./stamp-place";

type OverlayMode = "threats" | "risks" | "off";
type CanvasTool = "select" | "connect" | "pan";
type StampPlacePayload = { kind: "element"; type: string; label: string } | { kind: "boundary"; zone: ZoneStamp };

/**
 * Diagram colours have to be real values because React Flow requires them for
 * SVG attributes and for the minimap. They are resolved from the same design
 * tokens the stylesheet uses, so the canvas and the chrome never drift apart.
 */
function token(name: string, fallback: string): string {
  if (typeof window === "undefined") return fallback;
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

const INK = "#141c2b";
const OXIDE = "#6f2a1f";
const PATINA = "#1d585c";
const RULE = "#aeb8c4";
const SEV_MEDIUM = "#8a5a12";

function canvasColors() {
  return {
    ink: token("--ink", INK),
    oxide: token("--oxide", OXIDE),
    patina: token("--patina", PATINA),
    rule: token("--rule", RULE),
    sevMedium: token("--sev-medium", SEV_MEDIUM),
  };
}

export default function ArchitectureCanvas({
  modelId,
  locked,
  profile,
  onKitChange,
}: {
  modelId: string;
  locked: boolean;
  profile?: string | null;
  onKitChange?: (kit: ModelingKitId) => void;
}) {
  return (
    <ReactFlowProvider>
      <CanvasInner modelId={modelId} locked={locked} profile={profile} onKitChange={onKitChange} />
    </ReactFlowProvider>
  );
}

function CanvasInner({
  modelId,
  locked,
  profile,
  onKitChange,
}: {
  modelId: string;
  locked: boolean;
  profile?: string | null;
  onKitChange?: (kit: ModelingKitId) => void;
}) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setSheetCommands = useUi((s) => s.setSheetCommands);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const focusIds = useUi((s) => s.focusIds);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const issues = useUi((s) => s.issues);
  const { fitView, getNodes, getEdges, screenToFlowPosition } = useReactFlow();
  const nodesInitialized = useNodesInitialized();
  const arch = useQuery({ queryKey: ["architecture", modelId], queryFn: () => client.architecture(modelId) });
  const candidates = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({ queryKey: ["scenarios", modelId], queryFn: () => client.scenarios(modelId) });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const dataObjects = useQuery({ queryKey: ["data-objects", modelId], queryFn: () => client.dataObjects(modelId) });
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [selected, setSelected] = useState<Selection | null>(null);
  const selectedRef = useRef<Selection | null>(null);
  selectedRef.current = selected;
  // Remember the canvas selection in the UI store so the threat forms on other tabs can start
  // from the elements the analyst picked here. The canvas unmounts when its tab closes, so the
  // first render (always an empty selection) must not wipe what was remembered.
  const setCanvasSelectionIds = useUi((s) => s.setCanvasSelectionIds);
  const selectionRemembered = useRef(false);
  // The workspace keeps the canvas mounted when another model is opened, so drop the local
  // selection then; otherwise it would be remembered again as a selection of the new model.
  const selectionModelRef = useRef(modelId);
  useEffect(() => {
    if (!selectionRemembered.current) {
      selectionRemembered.current = true;
      return;
    }
    if (selectionModelRef.current !== modelId) {
      // Another model was opened while the canvas stayed mounted: drop the local selection and
      // do not remember it as the new model's. The old model's remembered ids stay tagged with
      // the old model, so the new model's threat forms read no canvas selection.
      selectionModelRef.current = modelId;
      setSelected(null);
      return;
    }
    setCanvasSelectionIds(idsOfSelection(selected), modelId);
  }, [selected, setCanvasSelectionIds, modelId]);
  const [overlayMode, setOverlayMode] = useState<OverlayMode>("threats");
  const [tool, setTool] = useState<CanvasTool>("select");
  const [connectFrom, setConnectFrom] = useState<string | null>(null);
  const connectFromRef = useRef<string | null>(null);
  connectFromRef.current = connectFrom;
  const [kitId, setKitId] = useState<ModelingKitId>(() => kitFromProfile(profile));
  const kit = kitOf(kitId);
  const archRef = useRef(arch.data);
  archRef.current = arch.data;
  const dragStart = useRef<{ id: string; x: number; y: number; members: Node[] } | null>(null);
  const panePointRef = useRef<{ x: number; y: number } | null>(null);
  const [paneMenuOpen, setPaneMenuOpen] = useState(false);
  /** Screen-space anchor so the menu opens at the pointer (not Trigger-wrapped pane). */
  const [paneMenuAnchor, setPaneMenuAnchor] = useState<{ x: number; y: number } | null>(null);
  const paneMenuPendingRef = useRef(false);
  const fittedKeyRef = useRef("");
  const connectPointer = useRef<{ start: { nodeId: string; x: number; y: number } | null; last: { x: number; y: number } | null }>({
    start: null,
    last: null,
  });
  const connectMoveCleanup = useRef<(() => void) | null>(null);
  const historyRef = useRef<HistoryStacks>(createHistory());
  const clipRef = useRef<CanvasFragment | null>(null);
  const applyingHistoryRef = useRef(false);
  const [stampPlacing, setStampPlacing] = useState(false);
  const stampPlaceRef = useRef<{
    payload: StampPlacePayload;
    x: number;
    y: number;
    started: boolean;
    pointerId: number;
  } | null>(null);
  const stampPlaceCleanup = useRef<(() => void) | null>(null);
  const stampClickGate = useRef(createStampClickGate());
  const stampGhostRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    setKitId(kitFromProfile(profile));
  }, [profile]);
  useEffect(() => {
    historyRef.current = createHistory();
    clipRef.current = null;
  }, [modelId]);
  useLayoutEffect(() => {
    if (!paneMenuAnchor || !paneMenuPendingRef.current) return;
    paneMenuPendingRef.current = false;
    setPaneMenuOpen(true);
  }, [paneMenuAnchor]);
  const closePaneMenu = useCallback(() => {
    setPaneMenuOpen(false);
    setPaneMenuAnchor(null);
    paneMenuPendingRef.current = false;
  }, []);
  const openPaneMenu = useCallback(
    (clientX: number, clientY: number) => {
      const p = screenToFlowPosition({ x: clientX, y: clientY });
      panePointRef.current = snapFlowPoint(p.x, p.y);
      paneMenuPendingRef.current = true;
      setPaneMenuOpen(false);
      setPaneMenuAnchor({ x: clientX, y: clientY });
    },
    [screenToFlowPosition],
  );
  const selectKit = (id: ModelingKitId) => {
    setKitId(id);
    onKitChange?.(id);
  };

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
    if (endpointDragRef.current) return;
    const selectedIds = idsOfSelection(selectedRef.current);
    setNodes(toNodes(arch.data, marks, issueMarks, focusIds, strideById, selectedIds));
    setEdges(toEdges(arch.data, marks, issueMarks, selectedIds));
  }, [arch.data, focusIds, issueMarks, marks, setEdges, setNodes, strideById]);
  useEffect(() => {
    if (
      !shouldFitCanvas({
        graphKey,
        fittedKey: fittedKeyRef.current,
        nodesInitialized,
        nodeCount: nodes.length,
      })
    ) {
      return;
    }
    fittedKeyRef.current = graphKey;
    const known = new Set(graphKey.split("|").filter(Boolean));
    const selectedIds = idsOfSelection(selectedRef.current);
    if (selectedIds.some((id) => !known.has(id))) setSelected(null);
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    void fitView({ padding: 0.24, duration: reduce ? 0 : 180 });
  }, [fitView, graphKey, nodes.length, nodesInitialized]);

  useEffect(
    () => () => {
      connectMoveCleanup.current?.();
      stampPlaceCleanup.current?.();
      stampClickGate.current.dispose();
      connectStartRef.current = null;
      connectPointerLastRef.current = null;
      endpointDragRef.current = false;
    },
    [],
  );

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
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["runs", modelId] });
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      // A save can change what the release gate and the re-model advice see.
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  // The sheet persists on every edit, so it has to say when that write is in
  // flight or failed — otherwise a rejected save looks like a silent no-op.
  const saving = save.isPending;
  const saveError = save.isError ? (save.error as Error).message : "";

  const exportSvg = useMutation({
    mutationFn: () => client.downloadDiagram(modelId, "svg"),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      if (architecturesEqual(current, next)) return;
      if (!applyingHistoryRef.current) {
        historyRef.current = pushHistory(historyRef.current, current);
      }
      archRef.current = next;
      qc.setQueryData(["architecture", modelId], next);
      save.mutate(next);
    },
    [locked, modelId, qc, save],
  );

  const persistView = useCallback(
    (snapshot?: { nodes?: Node[]; edges?: Edge[] }) => {
      persist(snapshot?.nodes ?? getNodes(), snapshot?.edges ?? getEdges());
    },
    [getEdges, getNodes, persist],
  );

  const applySnapshot = useCallback(
    (snapshot: Architecture) => {
      applyingHistoryRef.current = true;
      archRef.current = snapshot;
      qc.setQueryData(["architecture", modelId], snapshot);
      save.mutate(snapshot, {
        onSettled: () => {
          applyingHistoryRef.current = false;
        },
      });
    },
    [modelId, qc, save],
  );

  const undoSheet = useCallback(() => {
    if (locked || save.isPending) return;
    const current = archRef.current;
    if (!current) return;
    const result = undoHistory(historyRef.current, current);
    if (!result.applied) return;
    historyRef.current = result.stacks;
    applySnapshot(result.applied);
  }, [applySnapshot, locked, save.isPending]);

  const redoSheet = useCallback(() => {
    if (locked || save.isPending) return;
    const current = archRef.current;
    if (!current) return;
    const result = redoHistory(historyRef.current, current);
    if (!result.applied) return;
    historyRef.current = result.stacks;
    applySnapshot(result.applied);
  }, [applySnapshot, locked, save.isPending]);

  const copySelection = useCallback(() => {
    const current = archRef.current;
    if (!current) return;
    const ids = idsOfSelection(selectedRef.current);
    if (ids.length === 0) return;
    const fragment = fragmentFromSelection(current, ids);
    if (fragment) clipRef.current = fragment;
  }, []);

  const pasteFragment = useCallback(() => {
    if (locked) return;
    const current = archRef.current;
    if (!clipRef.current) {
      toast("Nothing to paste.");
      return;
    }
    if (!current) return;
    const { pasted, nextClipboard } = cloneFragment(clipRef.current);
    clipRef.current = nextClipboard;
    const merged: Architecture = {
      elements: [...current.elements, ...pasted.elements],
      flows: [...current.flows, ...pasted.flows],
      boundaries: [...current.boundaries, ...pasted.boundaries],
      memberships: [...current.memberships, ...pasted.memberships],
    };
    const picked = [
      ...pasted.elements.map((el) => ({ kind: "element" as const, id: el.id })),
      ...pasted.boundaries.map((b) => ({ kind: "boundary" as const, id: b.id })),
      ...pasted.flows.map((f) => ({ kind: "flow" as const, id: f.id })),
    ];
    const selectedIds = picked.map((row) => row.id);
    const nextNodes = toNodes(merged, marks, issueMarks, [], strideById, selectedIds);
    const nextEdges = toEdges(merged, marks, issueMarks, selectedIds);
    setSelected(selectionFromPicked(picked));
    setNodes(nextNodes);
    setEdges(nextEdges);
    persist(nextNodes, nextEdges, merged);
  }, [issueMarks, locked, marks, persist, setEdges, setNodes, strideById, toast]);

  const [endpointDragging, setEndpointDragging] = useState(false);
  const sheetCtx = useMemo(
    () => ({ locked, persistView, setEndpointDragging }),
    [locked, persistView],
  );

  const arrangeGraph = useCallback(() => {
    const current = archRef.current;
    if (!current) return;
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
  }, [fitView, getEdges, getNodes, persist, setNodes]);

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
      const action = classifyCanvasHotkey(e);
      if (action === "ignore" || action === null) return;
      if (action === "escape") {
        setSelected(null);
        // After the canvas tab was closed and reopened, the local selection starts empty while the
        // store still remembers the earlier one, so clear the remembered selection explicitly.
        setCanvasSelectionIds([], modelId);
        return;
      }
      if (action === "next-stride") {
        e.preventDefault();
        walkStride();
        return;
      }
      if (action === "arrange") {
        e.preventDefault();
        arrangeGraph();
        return;
      }
      if (action === "copy") {
        e.preventDefault();
        copySelection();
        return;
      }
      if (action === "undo") {
        e.preventDefault();
        undoSheet();
        return;
      }
      if (action === "redo") {
        e.preventDefault();
        redoSheet();
        return;
      }
      if (action === "paste") {
        e.preventDefault();
        pasteFragment();
        return;
      }
      if (locked) return;
      if (action === "select-tool") {
        setTool("select");
        setConnectFrom(null);
      }
      if (action === "connect-tool") setTool("connect");
      if (action === "pan-tool") setTool("pan");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [arrangeGraph, copySelection, locked, modelId, pasteFragment, redoSheet, setCanvasSelectionIds, undoSheet, walkStride]);

  useEffect(() => {
    setSheetCommands([
      { id: "canvas-undo", label: "Undo", hint: "Ctrl+Z", run: () => undoSheet() },
      { id: "canvas-redo", label: "Redo", hint: "Ctrl+Y", run: () => redoSheet() },
      { id: "canvas-paste", label: "Paste", hint: "Ctrl+V", run: () => pasteFragment() },
    ]);
    return () => setSheetCommands([]);
  }, [pasteFragment, redoSheet, setSheetCommands, undoSheet]);

  const commitDraft = useCallback(
    (
      draft: ReturnType<typeof draftFlow>,
      handles?: { sourceHandle?: string | null; targetHandle?: string | null },
    ) => {
      const id = `flow-${crypto.randomUUID()}`;
      const next = addEdge(
        {
          id,
          type: "flow",
          source: draft.source_id,
          target: draft.target_id,
          sourceHandle: handles?.sourceHandle ?? undefined,
          targetHandle: handles?.targetHandle ?? undefined,
          // A fresh flow has no name yet, so the box falls back to its protocol.
          label: draft.protocol,
          data: {
            protocol: draft.protocol,
            authentication_json: draft.authentication_json,
            encryption_json: draft.encryption_json,
          },
          markerEnd: flowMarker(canvasColors().ink),
        },
        getEdges(),
      ).map((edge) => ({ ...edge, selected: edge.id === id }));
      setNodes((nds) => nds.map((n) => ({ ...n, selected: false })));
      setEdges(next);
      setSelected({ kind: "flow", id });
      setConnectFrom(null);
      setTool("select");
      persist(getNodes(), next);
    },
    [getEdges, getNodes, persist, setEdges, setNodes],
  );

  const stopConnectPointer = useCallback(() => {
    connectMoveCleanup.current?.();
    connectMoveCleanup.current = null;
    connectPointer.current.start = null;
    connectPointer.current.last = null;
    connectStartRef.current = null;
    connectPointerLastRef.current = null;
  }, []);

  const onConnectStart = useCallback(
    (event: MouseEvent | TouchEvent, params: { nodeId: string | null }) => {
      if (!params.nodeId) return;
      const client = eventClientPoint(event);
      const p = screenToFlowPosition(client);
      connectPointer.current.start = { nodeId: params.nodeId, x: p.x, y: p.y };
      connectPointer.current.last = p;
      connectStartRef.current = connectPointer.current.start;
      connectPointerLastRef.current = p;
      connectMoveCleanup.current?.();
      const onMove = (move: PointerEvent) => {
        const next = screenToFlowPosition({ x: move.clientX, y: move.clientY });
        connectPointer.current.last = next;
        connectPointerLastRef.current = next;
      };
      window.addEventListener("pointermove", onMove, true);
      connectMoveCleanup.current = () => window.removeEventListener("pointermove", onMove, true);
    },
    [screenToFlowPosition],
  );

  const onConnectEnd = useCallback(
    (event: MouseEvent | TouchEvent, state: FinalConnectionState) => {
      try {
        if (locked || tool !== "connect") return;
        const fromNode = state.fromNode;
        const toNode = state.toNode;
        if (!fromNode || !toNode || fromNode.id === toNode.id) return;
        if (!isElementPair(fromNode.type, toNode.type)) return;
        if (state.isValid === false) return;
        const drop = screenToFlowPosition(eventClientPoint(event));
        const start = connectPointer.current.start ?? connectPointer.current.last ?? drop;
        const sourceKind = String((fromNode.data as { type?: string } | undefined)?.type ?? "");
        const targetKind = String((toNode.data as { type?: string } | undefined)?.type ?? "");
        if (!isFlowStamp(sourceKind) || !isFlowStamp(targetKind)) return;
        commitDraft(draftFlow(fromNode.id, toNode.id, sourceKind, targetKind), flowHandlesFromDrop(
          graphNodeRect(fromNode),
          graphNodeRect(toNode),
          start,
          drop,
        ));
      } finally {
        stopConnectPointer();
      }
    },
    [commitDraft, locked, screenToFlowPosition, stopConnectPointer, tool],
  );

  const onSelectionChange = useCallback(
    ({ nodes: selectedNodes, edges: selectedEdges }: { nodes: Node[]; edges: Edge[] }) => {
      const picked = [
        ...selectedNodes.map((n) => ({
          kind: (n.type === "boundary" ? "boundary" : "element") as "boundary" | "element",
          id: n.id,
        })),
        ...selectedEdges.map((e) => ({ kind: "flow" as const, id: e.id })),
      ];
      // Ignore empty flashes from programmatic node rebuilds after inspector edits.
      // Explicit clear happens via onPaneClick / delete handlers.
      if (picked.length === 0) return;
      const next = selectionFromPicked(picked);
      setSelected((prev) => (sameSelection(prev, next) ? prev : next));
    },
    [],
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
      if (next.flow) {
        const current = getNodes();
        const fromNode = current.find((n) => n.id === next.flow!.source_id);
        const toNode = current.find((n) => n.id === next.flow!.target_id);
        const handles =
          fromNode && toNode ? handlesFacingRects(graphNodeRect(fromNode), graphNodeRect(toNode)) : undefined;
        commitDraft(next.flow, handles);
      }
    },
    [commitDraft, getNodes, locked, tool],
  );

  const addNode = (type: string, label: string, at?: { x: number; y: number }) => {
    if (locked) return;
    const current = archRef.current;
    const id = crypto.randomUUID();
    const zones = getNodes().filter((n) => n.type === "boundary").map(graphNodeRect);
    const occupied = getNodes().filter((n) => n.type === "element").map(graphNodeRect);
    const preferred = selected?.kind === "boundary" ? selected.id : null;
    const size = stampSizeFor(type);
    const auto = placeStampInZone(zones, preferred, size, occupied);
    const position = resolveStampPosition(at, auto);
    const node: Node = {
      id,
      type: "element",
      position,
      style: { width: size.width, height: size.height },
      data: { label, type },
      zIndex: 10,
    };
    const next = [...getNodes(), node];
    setNodes(next);
    setSelected({ kind: "element", id });
    if (!current) return;
    const projected = architectureFromGraph(next, getEdges(), current);
    persist(next, getEdges(), {
      elements: projected.elements.map((el) =>
        el.id === id ? { ...el, properties_json: stampDefaults(type) } : el,
      ),
    });
  };

  const addBoundary = (zone: ZoneStamp, at?: { x: number; y: number }) => {
    if (locked) return;
    const parents = getNodes().filter((n) => n.type === "boundary").map(graphNodeRect);
    const auto = placeNestedZone(parents, { width: zone.width, height: zone.height }, parents);
    const position = resolveStampPosition(at, auto);
    const id = crypto.randomUUID();
    const node: Node = {
      id,
      type: "boundary",
      position,
      style: { width: zone.width, height: zone.height, zIndex: parents.length },
      data:
        zone.shape === "line"
          ? { label: zone.label, shape: "line", points: defaultLineBoundaryPoints() }
          : { label: zone.label },
      zIndex: parents.length,
    };
    const next = [...getNodes(), node];
    setNodes(next);
    setSelected({ kind: "boundary", id });
    persist(next, getEdges());
  };

  const finishStampPlace = (event: PointerEvent | ReactPointerEvent, commit: boolean) => {
    stampPlaceCleanup.current?.();
    stampPlaceCleanup.current = null;
    const gesture = stampPlaceRef.current;
    stampPlaceRef.current = null;
    setStampPlacing(false);
    if (!gesture?.started) return;
    stampClickGate.current.arm();
    if (!commit || locked) return;
    if (!canvasWrapAtPoint(event.clientX, event.clientY)) return;
    const p = screenToFlowPosition({ x: event.clientX, y: event.clientY });
    const point = snapFlowPoint(p.x, p.y);
    if (gesture.payload.kind === "element") addNode(gesture.payload.type, gesture.payload.label, point);
    else addBoundary(gesture.payload.zone, point);
  };

  const beginStampPlace = (payload: StampPlacePayload, event: ReactPointerEvent<HTMLButtonElement>) => {
    if (locked || event.button !== 0) return;
    stampPlaceCleanup.current?.();
    stampPlaceRef.current = {
      payload,
      x: event.clientX,
      y: event.clientY,
      started: false,
      pointerId: event.pointerId,
    };
    const onMove = (move: PointerEvent) => {
      const gesture = stampPlaceRef.current;
      if (!gesture || move.pointerId !== gesture.pointerId) return;
      if (!gesture.started && movementStartsPlace(move.clientX - gesture.x, move.clientY - gesture.y)) {
        gesture.started = true;
        setStampPlacing(true);
        const ghost = stampGhostRef.current;
        if (ghost) {
          ghost.textContent = payload.kind === "element" ? payload.label : payload.zone.label;
        }
      }
      if (gesture.started && stampGhostRef.current) {
        stampGhostRef.current.style.transform = `translate(${move.clientX + 12}px, ${move.clientY + 12}px)`;
      }
    };
    const onUp = (up: PointerEvent) => {
      const gesture = stampPlaceRef.current;
      if (gesture && up.pointerId !== gesture.pointerId) return;
      finishStampPlace(up, true);
    };
    const onCancel = (up: PointerEvent) => {
      const gesture = stampPlaceRef.current;
      if (gesture && up.pointerId !== gesture.pointerId) return;
      finishStampPlace(up, false);
    };
    window.addEventListener("pointermove", onMove, true);
    window.addEventListener("pointerup", onUp, true);
    window.addEventListener("pointercancel", onCancel, true);
    stampPlaceCleanup.current = () => {
      window.removeEventListener("pointermove", onMove, true);
      window.removeEventListener("pointerup", onUp, true);
      window.removeEventListener("pointercancel", onCancel, true);
    };
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      /* untrusted automation or pointer already released */
    }
  };

  const onStampClick = (action: () => void) => () => {
    if (stampClickGate.current.consume()) return;
    action();
  };

  const cancelNativeStampDrag = (event: { preventDefault(): void }) => {
    event.preventDefault();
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
            const rect = graphNodeRect(n);
            const data = n.data as {
              label?: string;
              shape?: "box" | "line";
              points?: { x: number; y: number }[];
              show_label?: boolean;
            };
            return {
              id: n.id,
              name: String(data.label ?? ""),
              x: n.position.x,
              y: n.position.y,
              width: rect.width,
              height: rect.height,
              shape: data.shape,
              points: data.points,
              show_label: data.show_label,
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
    <div
      className={[
        "canvas-desk",
        stampPlacing ? "is-stamp-placing" : "",
        locked ? "is-locked" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      {locked && (
        <p className="canvas-locked" role="status">
          Architecture locked — unlock to edit the sheet.
        </p>
      )}
      {!locked && saving && (
        <p className="canvas-locked canvas-saving" role="status" aria-busy="true">
          Saving…
        </p>
      )}
      {!locked && !saving && saveError && (
        <p className="canvas-locked canvas-save-error" role="alert">
          Not saved — {saveError}
        </p>
      )}
      <div className="palette" role="toolbar" aria-label="Architecture tools">
        <div className="palette-group">
          <p className="palette-label">Tools</p>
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
          <button
            className="btn"
            aria-pressed={tool === "connect"}
            disabled={locked}
            title={locked ? "Unlock architecture to connect elements" : undefined}
            onClick={() => setTool("connect")}
          >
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
        </div>
        <span className="palette-rule" />
        <div className="palette-group">
          <p className="palette-label">Kit</p>
          <div className="palette-kits" role="group" aria-label="Modeling kit">
            {kits().map((item) => (
              <button
                key={item.id}
                className="btn"
                aria-pressed={kitId === item.id}
                onClick={() => selectKit(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
        <span className="palette-rule" />
        <div className="palette-group">
          <p className="palette-label">Stamps</p>
          {sharedStamps().map((stamp) => (
            <button
              key={stamp.type}
              className="btn stamp-btn"
              disabled={locked}
              onPointerDown={(event) => beginStampPlace({ kind: "element", type: stamp.type, label: stamp.label }, event)}
              onDragStart={cancelNativeStampDrag}
              onClick={onStampClick(() => addNode(stamp.type, stamp.label))}
            >
              <StampGlyph type={stamp.type} />
              {stamp.label}
            </button>
          ))}
          {kit.stamps.map((stamp) => (
            <button
              key={stamp.type}
              className="btn stamp-btn"
              disabled={locked}
              onPointerDown={(event) => beginStampPlace({ kind: "element", type: stamp.type, label: stamp.label }, event)}
              onDragStart={cancelNativeStampDrag}
              onClick={onStampClick(() => addNode(stamp.type, stamp.label))}
            >
              <StampGlyph type={stamp.type} />
              {stamp.label}
            </button>
          ))}
          {kit.zones.map((zone) => (
            <button
              key={`${zone.shape ?? "box"}:${zone.label}`}
              className="btn stamp-btn"
              disabled={locked}
              onPointerDown={(event) => beginStampPlace({ kind: "boundary", zone }, event)}
              onDragStart={cancelNativeStampDrag}
              onClick={onStampClick(() => addBoundary(zone))}
            >
              <ZoneGlyph shape={zone.shape} />
              {zone.label}
            </button>
          ))}
        </div>
        <span className="palette-rule" />
        <div className="palette-group">
          <p className="palette-label">Sheet</p>
          <button className="btn" disabled={locked} title={locked ? "Unlock architecture to arrange" : undefined} onClick={arrangeGraph}>
            Arrange
          </button>
          <button className="btn" disabled={locked} title={locked ? "Unlock architecture to annotate STRIDE" : undefined} onClick={walkStride}>
            Next STRIDE
          </button>
          <button
            className="btn"
            aria-pressed={overlayMode !== "off"}
            aria-label={`Overlay marks: ${overlayMode === "threats" ? "threats" : overlayMode === "risks" ? "risk heat" : "off"}`}
            onClick={() =>
              setOverlayMode((mode) => (mode === "threats" ? "risks" : mode === "risks" ? "off" : "threats"))
            }
          >
            {overlayMode === "threats" ? "Threats" : overlayMode === "risks" ? "Risk heat" : "Marks off"}
          </button>
        </div>
      </div>
      <div className="canvas-stage">
        <CanvasSheetProvider value={sheetCtx}>
          {arch.isLoading && (
            <div className="busy canvas-empty" role="status">
              Loading architecture…
            </div>
          )}
          {!arch.isLoading && nodesInitialized && nodes.length === 0 && (
            <p className="canvas-empty display">Place a process, store, or trust boundary on the sheet.</p>
          )}
          <DropdownMenu.Root
            open={paneMenuOpen}
            onOpenChange={(open) => {
              if (!open) closePaneMenu();
              else setPaneMenuOpen(true);
            }}
            modal={false}
          >
            {paneMenuAnchor ? (
              <DropdownMenu.Trigger asChild>
                <button
                  type="button"
                  aria-hidden
                  tabIndex={-1}
                  className="canvas-context-menu-anchor"
                  style={{ left: paneMenuAnchor.x, top: paneMenuAnchor.y }}
                />
              </DropdownMenu.Trigger>
            ) : null}
            <div
              className="canvas-wrap"
              data-tool={tool}
              onContextMenuCapture={(event) => {
                // Always suppress the browser menu on the sheet; XYFlow decides
                // click-vs-drag and only then calls onPaneContextMenu for a click.
                event.preventDefault();
              }}
            >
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
                onConnectStart={onConnectStart}
                onConnectEnd={onConnectEnd}
                connectionLineComponent={FlowConnectionLine}
                connectionRadius={8}
                onNodeClick={onNodeClick}
                isValidConnection={(conn) => {
                  const current = getNodes();
                  const source = current.find((n) => n.id === conn.source);
                  const target = current.find((n) => n.id === conn.target);
                  const sourceKind = String((source?.data as { type?: string } | undefined)?.type ?? "");
                  const targetKind = String((target?.data as { type?: string } | undefined)?.type ?? "");
                  return (
                    isElementPair(source?.type, target?.type) &&
                    conn.source !== conn.target &&
                    isFlowStamp(sourceKind) &&
                    isFlowStamp(targetKind)
                  );
                }}
                nodeTypes={nodeTypes}
                edgeTypes={edgeTypes}
                connectionMode={ConnectionMode.Loose}
                snapToGrid
                snapGrid={[GRID_SIZE, GRID_SIZE]}
                onNodeDragStart={(_, node) => {
                  dragStart.current = { id: node.id, x: node.position.x, y: node.position.y, members: getNodes() };
                }}
                onNodeDrag={(_, node) => {
                  const start = dragStart.current;
                  if (!start || start.id !== node.id || node.type !== "boundary") return;
                  if (isLineBoundary(node.data as { shape?: string })) return;
                  const dx = node.position.x - start.x;
                  const dy = node.position.y - start.y;
                  const memberships = membershipsFromGeometry(
                    start.members.filter((n) => n.type === "element").map(graphNodeRect),
                    start.members.filter((n) => n.type === "boundary").map(graphNodeRect),
                  );
                  const moved = applyBoundaryDelta(
                    start.members
                      .filter((n) => n.type === "element")
                      .map((n) => ({ id: n.id, x: n.position.x, y: n.position.y })),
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
                onSelectionChange={onSelectionChange}
                onPaneClick={() => {
                  closePaneMenu();
                  setSelected(null);
                  // Same as Escape: an empty local selection after a remount must still clear what
                  // the store remembers for the threat forms.
                  setCanvasSelectionIds([], modelId);
                  setFocusIds([]);
                  setConnectFrom(null);
                  setNodes((nds) => nds.map((n) => ({ ...n, selected: false })));
                  setEdges((eds) => eds.map((e) => ({ ...e, selected: false })));
                }}
                onPaneContextMenu={(event) => {
                  event.preventDefault();
                  openPaneMenu(event.clientX, event.clientY);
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
                selectionOnDrag={tool === "select" && !endpointDragging && !stampPlacing}
                panOnDrag={tool === "pan" ? [0, 1, 2] : [1, 2]}
                multiSelectionKeyCode="Shift"
                nodesDraggable={!locked && tool !== "connect" && !endpointDragging && !stampPlacing}
                nodesConnectable={!locked && tool === "connect"}
                elementsSelectable
                proOptions={{ hideAttribution: true }}
              >
                <Controls />
                <MiniMap
                  pannable
                  zoomable
                  nodeColor={(node) => (node.type === "boundary" ? canvasColors().patina : canvasColors().ink)}
                  />
                <Background color={canvasColors().rule} gap={GRID_SIZE} size={1} />
              </ReactFlow>
            </div>
            <DropdownMenu.Portal>
              <DropdownMenu.Content className="menu canvas-context-menu" side="bottom" align="start" sideOffset={0}>
                <DropdownMenu.Label className="menu-meta">Add</DropdownMenu.Label>
                {sharedStamps().map((stamp) => (
                  <DropdownMenu.Item
                    key={stamp.type}
                    className="menu-item"
                    disabled={locked}
                    onSelect={() => {
                      const at = panePointRef.current;
                      if (!at) return;
                      addNode(stamp.type, stamp.label, at);
                    }}
                  >
                    <StampGlyph type={stamp.type} /> {stamp.label}
                  </DropdownMenu.Item>
                ))}
                {kit.stamps.map((stamp) => (
                  <DropdownMenu.Item
                    key={stamp.type}
                    className="menu-item"
                    disabled={locked}
                    onSelect={() => {
                      const at = panePointRef.current;
                      if (!at) return;
                      addNode(stamp.type, stamp.label, at);
                    }}
                  >
                    <StampGlyph type={stamp.type} /> {stamp.label}
                  </DropdownMenu.Item>
                ))}
                {kit.zones.map((zone) => (
                  <DropdownMenu.Item
                    key={`${zone.shape ?? "box"}:${zone.label}`}
                    className="menu-item"
                    disabled={locked}
                    onSelect={() => {
                      const at = panePointRef.current;
                      if (!at) return;
                      addBoundary(zone, at);
                    }}
                  >
                    <ZoneGlyph shape={zone.shape} /> {zone.label}
                  </DropdownMenu.Item>
                ))}
                <DropdownMenu.Separator className="menu-sep" />
                <DropdownMenu.Label className="menu-meta">Actions</DropdownMenu.Label>
                <DropdownMenu.Item
                  className="menu-item"
                  disabled={locked || !selected}
                  onSelect={() => removeSelection()}
                >
                  Delete selection
                </DropdownMenu.Item>
                <DropdownMenu.Item className="menu-item" onSelect={() => arrangeGraph()}>
                  Arrange
                </DropdownMenu.Item>
                <DropdownMenu.Item className="menu-item" onSelect={() => walkStride()}>
                  Next STRIDE
                </DropdownMenu.Item>
                <DropdownMenu.Item className="menu-item" onSelect={() => exportSvg.mutate()}>
                  Export SVG
                </DropdownMenu.Item>
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu.Root>
        </CanvasSheetProvider>
      </div>
      {model ? (
        <CanvasInspector
          arch={model}
          projection={architectureFromGraph(nodes, edges, model)}
          locked={locked}
          selection={selected}
          linked={selected && selected.kind !== "many" ? linkedRecordsFor(selected.id, catalog) : []}
          dataOptions={(dataObjects.data ?? [])
            .map((row) => ({
              id: String(row.id ?? ""),
              name: String(row.name ?? row.id ?? ""),
              sensitivity: typeof row.sensitivity === "string" ? row.sensitivity : undefined,
            }))
            .filter((row) => row.id.length > 0)}
          stride={
            selected?.kind === "flow"
              ? (strideById.get(selected.id) ?? [])
              : selected?.kind === "element" &&
                  isFlowStamp(model.elements.find((el) => el.id === selected.id)?.type)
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
                    label: patch.name ?? e.label,
                    data: {
                      ...e.data,
                      protocol: patch.protocol ?? e.data?.protocol,
                      authentication_json: patch.authentication_json,
                      encryption_json: patch.encryption_json,
                      ...(patch.data_ids_json !== undefined ? { data_ids_json: patch.data_ids_json } : {}),
                    },
                  }
                : e,
            );
            setEdges(nextEdges);
            persist(getNodes(), nextEdges, { flows });
          }}
          onBoundary={(id, patch) => {
            const showLabel =
              patch.properties_json !== undefined
                ? parseJsonObject(patch.properties_json).show_label === true
                : undefined;
            const nextNodes = getNodes().map((n) =>
              n.id === id
                ? {
                    ...n,
                    data: {
                      ...n.data,
                      label: patch.name,
                      ...(showLabel !== undefined ? { show_label: showLabel } : {}),
                    },
                  }
                : n,
            );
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
      <div ref={stampGhostRef} className="stamp-place-ghost" hidden={!stampPlacing} aria-hidden />
    </div>
  );
}

function idsOfSelection(selection: Selection | null): string[] {
  if (!selection) return [];
  return selection.kind === "many" ? selection.ids : [selection.id];
}

function eventClientPoint(event: MouseEvent | TouchEvent): { x: number; y: number } {
  if ("changedTouches" in event) {
    const touch = event.touches[0] ?? event.changedTouches[0];
    if (touch) return { x: touch.clientX, y: touch.clientY };
  }
  return { x: (event as MouseEvent).clientX, y: (event as MouseEvent).clientY };
}

function toNodes(
  arch: Architecture,
  marks: Map<string, OverlayMark>,
  issueMarks: Map<string, IssueMark>,
  focusIds: string[],
  strideById: Map<string, StrideBucket[]>,
  selectedIds: string[] = [],
): Node[] {
  const focused = new Set(focusIds);
  const selected = new Set(selectedIds);
  const boundaries: Node[] = arch.boundaries.map((b) => {
    const depth = boundaryDepth(b.id, arch.boundaries);
    const props = parseJsonObject(b.properties_json ?? "{}");
    const line = props.shape === "line";
    return {
      id: b.id,
      type: "boundary",
      position: { x: b.position_x, y: b.position_y },
      style: { width: b.width, height: b.height, zIndex: depth },
      data: {
        label: b.name,
        shape: line ? "line" : undefined,
        points: line ? normalizeLinePoints(props.points) : undefined,
        show_label: line ? props.show_label === true : undefined,
      },
      selectable: true,
      selected: selected.has(b.id) || focused.has(b.id),
      zIndex: depth,
    };
  });
  const elements: Node[] = arch.elements.map((el) => ({
    id: el.id,
    type: "element",
    position: { x: el.position_x, y: el.position_y },
    style: {
      width: el.width > 0 ? el.width : stampSizeFor(el.type).width,
      height: el.height > 0 ? el.height : stampSizeFor(el.type).height,
    },
    data: {
      label: el.name,
      type: el.type,
      overlay: marks.get(el.id),
      issue: issueMarks.get(el.id),
      focused: focused.has(el.id),
      stride: isFlowStamp(el.type) ? strideById.get(el.id) : undefined,
    },
    zIndex: 10,
    selected: selected.has(el.id) || focused.has(el.id),
  }));
  return [...boundaries, ...elements];
}

function toEdges(
  arch: Architecture,
  overlayMarks: Map<string, OverlayMark>,
  issueMarks: Map<string, IssueMark>,
  selectedIds: string[] = [],
): Edge[] {
  const selected = new Set(selectedIds);
  const palette = canvasColors();
  return projectFlows(arch.flows, overlayMarks, issueMarks).map((flow) => {
    const color =
      flow.issue?.level === "error"
        ? palette.oxide
        : flow.overlay
          ? markColor(flow.overlay.severity)
          : flow.crosses
            ? palette.oxide
            : palette.ink;
    return {
      id: flow.id,
      type: "flow",
      source: flow.source,
      target: flow.target,
      sourceHandle: flow.sourceHandle,
      targetHandle: flow.targetHandle,
      // The label box carries the flow name; the protocol is chrome beside it.
      label: flow.name ?? flow.protocol ?? "",
      selected: selected.has(flow.id),
      className:
        [
          flow.crosses ? "flow-crossing" : "",
          flow.issue ? "flow-issue" : "",
          flow.overlay ? `flow-mark flow-mark-${flow.overlay.severity}` : "",
        ]
          .filter(Boolean)
          .join(" ") || undefined,
      markerEnd: flowMarker(color),
      style: {
        stroke: color,
        strokeDasharray: flow.crosses ? "6 4" : undefined,
        strokeWidth: flow.overlay ? 2.4 : 1.5,
      },
      data: {
        protocol: flow.protocol,
        authentication_json: flow.authentication_json,
        encryption_json: flow.encryption_json,
        overlay: flow.overlay,
        issue: flow.issue,
        crosses: flow.crosses,
        waypoints: flow.waypoints,
        label_along: flow.label_along,
      },
    };
  });
}

function markColor(severity: string) {
  const palette = canvasColors();
  if (severity === "critical" || severity === "high") return palette.oxide;
  if (severity === "medium") return palette.sevMedium;
  return palette.ink;
}
