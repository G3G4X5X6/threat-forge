import { useEffect, useState } from "react";
import type { Architecture } from "../api";
import { prettyStatus } from "../lib/copy";
import {
  isLineBoundary,
  readFlag,
  writeFlag,
  stridePrompt,
  ruleFlagsFor,
  unionRuleFlags,
  type LinkedRecord,
  type StrideBucket,
} from "./graph";

export type Selection =
  | { kind: "element"; id: string }
  | { kind: "boundary"; id: string }
  | { kind: "flow"; id: string }
  | { kind: "many"; ids: string[] };

export type PickedCanvasItem = { kind: "element" | "boundary" | "flow"; id: string };

export function selectionFromPicked(picked: PickedCanvasItem[]): Selection | null {
  if (picked.length === 0) return null;
  if (picked.length === 1) return picked[0]!;
  return { kind: "many", ids: picked.map((row) => row.id) };
}

export function sameSelection(a: Selection | null, b: Selection | null): boolean {
  if (a === b) return true;
  if (!a || !b || a.kind !== b.kind) return false;
  if (a.kind === "many" && b.kind === "many") {
    return a.ids.length === b.ids.length && a.ids.every((id, i) => id === b.ids[i]);
  }
  if (a.kind === "many" || b.kind === "many") return false;
  return a.id === b.id;
}

export function CanvasInspector({
  arch,
  projection,
  locked,
  selection,
  onDelete,
  onElement,
  onFlow,
  onBoundary,
  onJump,
  linked,
  stride,
  onBulkFlag,
}: {
  arch: Architecture;
  projection: Architecture;
  locked: boolean;
  selection: Selection | null;
  onDelete: () => void;
  onElement: (id: string, patch: { name: string; properties_json: string }) => void;
  onFlow: (id: string, patch: { name: string; protocol: string; authentication_json: string; encryption_json: string }) => void;
  onBoundary: (id: string, patch: { name: string; properties_json?: string }) => void;
  onJump: (record: LinkedRecord) => void;
  linked: LinkedRecord[];
  stride: StrideBucket[];
  onBulkFlag: (ids: string[], path: string[], value: boolean) => void;
}) {
  const element =
    selection?.kind === "element"
      ? (projection.elements.find((e) => e.id === selection.id) ?? arch.elements.find((e) => e.id === selection.id))
      : undefined;
  const flow =
    selection?.kind === "flow"
      ? (projection.flows.find((f) => f.id === selection.id) ?? arch.flows.find((f) => f.id === selection.id))
      : undefined;
  const boundary =
    selection?.kind === "boundary"
      ? (projection.boundaries.find((b) => b.id === selection.id) ?? arch.boundaries.find((b) => b.id === selection.id))
      : undefined;
  const memberships = element ? projection.memberships.filter((m) => m.element_id === element.id) : [];
  const crosses = flow ? readFlag(flow.properties_json, ["crosses_trust_boundary"]) : false;
  const sourceName = flow
    ? (projection.elements.find((el) => el.id === flow.source_id)?.name ?? flow.source_id)
    : "";
  const targetName = flow
    ? (projection.elements.find((el) => el.id === flow.target_id)?.name ?? flow.target_id)
    : "";
  const heading =
    element ? "Component" : flow ? "Data flow" : boundary ? "Trust boundary" : selection?.kind === "many" ? "Selection" : "Selection";
  const bulkElements =
    selection?.kind === "many" ? projection.elements.filter((el) => selection.ids.includes(el.id)) : [];

  return (
    <aside className="inspector">
      <div className="kicker">{heading}</div>
      {!selection && <div className="empty">Select a component, flow, or trust boundary.</div>}
      {selection?.kind === "many" && (
        <p className="kicker">
          {selection.ids.length} selected
          {bulkElements.length > 0 ? `, ${bulkElements.length} components.` : "."} Shift-click or drag a box to add more.
        </p>
      )}
      {bulkElements.length > 0 && (
        <BulkEditor locked={locked} elements={bulkElements} onChange={(path, value) => onBulkFlag(bulkElements.map((el) => el.id), path, value)} />
      )}
      {element && (
        <ElementEditor
          key={element.id}
          locked={locked}
          element={element}
          zones={memberships.map((m) => projection.boundaries.find((b) => b.id === m.boundary_id)?.name ?? m.boundary_id)}
          onChange={(patch) => onElement(element.id, patch)}
        />
      )}
      {flow && (
        <FlowEditor
          key={flow.id}
          locked={locked}
          flow={flow}
          sourceName={sourceName}
          targetName={targetName}
          crosses={crosses}
          onChange={(patch) => onFlow(flow.id, patch)}
        />
      )}
      {boundary && (
        <>
          <label className="field">
            <span>Name</span>
            <input
              disabled={locked}
              defaultValue={boundary.name}
              onBlur={(e) => onBoundary(boundary.id, { name: e.target.value })}
            />
          </label>
          {isLineBoundary(boundary) && (
            <label className="check">
              <input
                type="checkbox"
                disabled={locked}
                checked={readFlag(boundary.properties_json ?? "{}", ["show_label"])}
                onChange={(e) =>
                  onBoundary(boundary.id, {
                    name: boundary.name,
                    properties_json: writeFlag(boundary.properties_json ?? "{}", ["show_label"], e.target.checked),
                  })
                }
              />
              Show name on line
            </label>
          )}
        </>
      )}
      {stride.length > 0 && <StrideBoard buckets={stride} onJump={onJump} />}
      {selection && (
        <button className="btn btn-danger" disabled={locked} onClick={onDelete}>
          {selection.kind === "many" ? "Delete selected" : "Delete"}
        </button>
      )}
      {linked.length > 0 && (
        <div className="linked">
          <div className="kicker">Linked work</div>
          {linked.map((row) => (
            <button key={`${row.kind}-${row.id}`} className="btn" onClick={() => onJump(row)}>
              <span className="kicker">{row.kind}</span>
              {row.title}
              {row.status && <span className="kicker"> {prettyStatus(row.status)}</span>}
            </button>
          ))}
        </div>
      )}
    </aside>
  );
}

function StrideBoard({ buckets, onJump }: { buckets: StrideBucket[]; onJump: (record: LinkedRecord) => void }) {
  const covered = buckets.filter((row) => row.count > 0).length;
  return (
    <div className="stride-board">
      <p className="kicker">
        STRIDE {covered}/{buckets.length} covered
      </p>
      <div className="stride-grid">
        {buckets.map((bucket) => {
          const hit = bucket.count > 0;
          const inner = (
            <>
              <span className="stride-letter">{bucket.letter}</span>
              <span>{bucket.label}</span>
              <span className="kicker">
                {hit ? `${bucket.count} finding${bucket.count === 1 ? "" : "s"}` : stridePrompt(bucket.id)}
              </span>
            </>
          );
          if (bucket.record) {
            return (
              <button key={bucket.id} className="stride-cell" data-hit="true" type="button" onClick={() => onJump(bucket.record!)}>
                {inner}
              </button>
            );
          }
          return (
            <div key={bucket.id} className="stride-cell" data-hit={hit ? "true" : "false"}>
              {inner}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function BulkEditor({
  elements,
  locked,
  onChange,
}: {
  elements: Architecture["elements"];
  locked: boolean;
  onChange: (path: string[], value: boolean) => void;
}) {
  const all = (path: string[], fallback = false) => elements.every((el) => readFlag(el.properties_json, path, fallback));
  const flags = unionRuleFlags(elements.map((el) => el.type));
  return (
    <>
      {flags.map((flag) => (
        <label key={flag.path.join(".")} className="check">
          <input
            type="checkbox"
            disabled={locked}
            checked={all(flag.path, flag.fallback ?? false)}
            onChange={(e) => onChange(flag.path, e.target.checked)}
          />
          {flag.label}
        </label>
      ))}
    </>
  );
}

function ElementEditor({
  element,
  locked,
  zones,
  onChange,
}: {
  element: Architecture["elements"][number];
  locked: boolean;
  zones: string[];
  onChange: (patch: { name: string; properties_json: string }) => void;
}) {
  const [name, setName] = useState(element.name);
  const [props, setProps] = useState(element.properties_json);
  useEffect(() => {
    setName(element.name);
    setProps(element.properties_json);
  }, [element.id, element.name, element.properties_json]);
  const commit = (nextName = name, nextProps = props) => onChange({ name: nextName, properties_json: nextProps });
  const toggle = (path: string[], value: boolean) => {
    const next = writeFlag(props, path, value);
    setProps(next);
    commit(name, next);
  };
  const isText = element.type === "text";
  return (
    <>
      <label className="field">
        <span>{isText ? "Text" : "Name"}</span>
        {isText ? (
          <textarea
            disabled={locked}
            rows={5}
            value={name}
            onChange={(e) => setName(e.target.value)}
            onBlur={() => commit()}
          />
        ) : (
          <input
            disabled={locked}
            value={name}
            onChange={(e) => setName(e.target.value)}
            onBlur={() => commit()}
          />
        )}
      </label>
      {ruleFlagsFor(element.type).map((flag) => (
        <label key={flag.path.join(".")} className="check">
          <input
            type="checkbox"
            disabled={locked}
            checked={readFlag(props, flag.path, flag.fallback ?? false)}
            onChange={(e) => toggle(flag.path, e.target.checked)}
          />
          {flag.label}
        </label>
      ))}
      {zones.length > 0 && <p className="kicker">Inside {zones.join(", ")}</p>}
    </>
  );
}

function FlowEditor({
  flow,
  locked,
  crosses,
  sourceName,
  targetName,
  onChange,
}: {
  flow: Architecture["flows"][number];
  locked: boolean;
  crosses: boolean;
  sourceName: string;
  targetName: string;
  onChange: (patch: { name: string; protocol: string; authentication_json: string; encryption_json: string }) => void;
}) {
  const [name, setName] = useState(flow.name ?? "");
  const [protocol, setProtocol] = useState(flow.protocol ?? "HTTPS");
  const [auth, setAuth] = useState(flow.authentication_json);
  const [enc, setEnc] = useState(flow.encryption_json);
  useEffect(() => {
    setName(flow.name ?? "");
    setProtocol(flow.protocol ?? "HTTPS");
    setAuth(flow.authentication_json);
    setEnc(flow.encryption_json);
  }, [flow.id, flow.name, flow.protocol, flow.authentication_json, flow.encryption_json]);
  const commit = (next = { name, protocol, authentication_json: auth, encryption_json: enc }) => onChange(next);
  return (
    <>
      <p className="kicker">
        {sourceName} → {targetName}
      </p>
      <label className="field">
        <span>Name</span>
        <input disabled={locked} value={name} onChange={(e) => setName(e.target.value)} onBlur={() => commit()} />
      </label>
      <label className="field">
        <span>Protocol</span>
        <input
          disabled={locked}
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
          onBlur={() => commit()}
        />
      </label>
      <label className="check">
        <input
          type="checkbox"
          disabled={locked}
          checked={readFlag(enc, ["enabled"], true)}
          onChange={(e) => {
            const next = writeFlag(enc, ["enabled"], e.target.checked);
            setEnc(next);
            commit({ name, protocol, authentication_json: auth, encryption_json: next });
          }}
        />
        Encrypted in transit
      </label>
      <label className="check">
        <input
          type="checkbox"
          disabled={locked}
          checked={readFlag(auth, ["required"])}
          onChange={(e) => {
            const next = writeFlag(auth, ["required"], e.target.checked);
            setAuth(next);
            commit({ name, protocol, authentication_json: next, encryption_json: enc });
          }}
        />
        Authenticated
      </label>
      <p className="kicker">{crosses ? "Crosses a trust boundary." : "Stays inside the same trust zones."}</p>
    </>
  );
}
