import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import type { AuthUser, Candidate } from "../api";
import { client } from "../api";
import ArchitectureCanvas from "../canvas/ArchitectureCanvas";

const EXAMPLE = `schema_version: "1.0"
id: "tm-example"
name: "Example REST API"
environment: "production"
elements:
  - id: internet
    type: external_entity
    name: Internet User
  - id: api
    type: process
    subtype: service
    name: API Service
    properties:
      internet_exposed: true
      authentication:
        required: false
  - id: db
    type: data_store
    name: PostgreSQL Database
flows:
  - id: flow-1
    source_id: internet
    target_id: api
    protocol: HTTPS
    authentication: { required: false }
    encryption: { enabled: true }
  - id: flow-2
    source_id: api
    target_id: db
    protocol: PostgreSQL
    encryption: { enabled: true }
boundaries:
  - id: production-boundary
    name: Production
`;

type Tab = "canvas" | "candidates" | "threats" | "risks" | "controls" | "findings" | "reports" | "audit";

export default function WorkspacePage({ user }: { user: AuthUser }) {
  const { modelId = "" } = useParams();
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("canvas");
  const model = useQuery({ queryKey: ["model", modelId], queryFn: () => client.model(modelId) });
  const validate = useMutation({ mutationFn: () => client.validate(modelId) });
  const analyze = useMutation({
    mutationFn: () => client.analyze(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      setTab("candidates");
    },
  });
  const loadExample = useMutation({
    mutationFn: () => client.importModel(modelId, EXAMPLE),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["architecture", modelId] }),
  });
  const lock = useMutation({
    mutationFn: () => (model.data?.architecture_locked ? client.unlock(modelId) : client.lock(modelId)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["model", modelId] }),
  });

  return (
    <div className="workspace">
      <div className="topbar">
        <Link to="/projects" className="brand">Threat Modeling</Link>
        <strong>{String(model.data?.name ?? "Model")}</strong>
        <span className="badge">{String(model.data?.status ?? "draft")}</span>
        <div className="grow" />
        <span className="muted">{user.email}</span>
        <button onClick={() => loadExample.mutate()}>Load example</button>
        <button onClick={() => lock.mutate()}>{model.data?.architecture_locked ? "Unlock" : "Lock"} architecture</button>
        <button onClick={() => validate.mutate()}>Validate</button>
        <button className="primary" onClick={() => analyze.mutate()}>Analyze</button>
      </div>
      {validate.data && (
        <div className="muted" style={{ padding: "6px 12px" }}>
          {validate.data.issues.length === 0
            ? "Validation passed."
            : validate.data.issues.map((i) => `${i.level}:${i.code}`).join(" · ")}
        </div>
      )}
      <div className="tabs">
        {(["canvas", "candidates", "threats", "risks", "controls", "findings", "reports", "audit"] as Tab[]).map((t) => (
          <button key={t} data-active={tab === t} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </div>
      {tab === "canvas" && <ArchitectureCanvas modelId={modelId} locked={Boolean(model.data?.architecture_locked)} />}
      {tab === "candidates" && <Candidates modelId={modelId} />}
      {tab === "threats" && <Records modelId={modelId} queryKey="threats" loader={client.threats} />}
      {tab === "risks" && <Risks modelId={modelId} />}
      {tab === "controls" && <Controls modelId={modelId} />}
      {tab === "findings" && <Records modelId={modelId} queryKey="findings" loader={client.findings} />}
      {tab === "reports" && <Reports modelId={modelId} />}
      {tab === "audit" && <Audit />}
    </div>
  );
}

function Candidates({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const act = useMutation({
    mutationFn: ({ id, action, reason }: { id: string; action: "accept" | "reject" | "suppress"; reason?: string }) => {
      if (action === "accept") return client.accept(id);
      if (action === "reject") return client.reject(id, reason ?? "not applicable");
      return client.suppress(id, reason ?? "accepted risk for now");
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
    },
  });
  return (
    <div className="page">
      <table className="table">
        <thead>
          <tr>
            <th>Title</th>
            <th>Rule</th>
            <th>Severity</th>
            <th>Status</th>
            <th>Evidence</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((c: Candidate) => (
            <tr key={c.id}>
              <td>{c.title}</td>
              <td>{c.rule_id}</td>
              <td className={`sev-${c.severity}`}>{c.severity}</td>
              <td>{c.status}</td>
              <td className="muted">{safeJson(c.evidence_json)}</td>
              <td className="row">
                {c.status === "candidate" && (
                  <>
                    <button className="primary" onClick={() => act.mutate({ id: c.id, action: "accept" })}>Accept</button>
                    <button onClick={() => act.mutate({ id: c.id, action: "reject", reason: "false positive" })}>Reject</button>
                    <button onClick={() => act.mutate({ id: c.id, action: "suppress", reason: "tracked elsewhere" })}>Suppress</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Records({
  modelId,
  queryKey,
  loader,
}: {
  modelId: string;
  queryKey: string;
  loader: (id: string) => Promise<Array<Record<string, unknown>>>;
}) {
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  return (
    <div className="page">
      <table className="table">
        <thead>
          <tr>
            <th>Title</th>
            <th>Severity / Score</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((row) => (
            <tr key={String(row.id)}>
              <td>{String(row.title ?? row.control_id ?? row.id)}</td>
              <td>{String(row.severity ?? row.final_score ?? "")}</td>
              <td>{String(row.status)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Risks({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const treat = useMutation({
    mutationFn: ({ id, strategy }: { id: string; strategy: string }) => client.treatRisk(id, strategy),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["risks", modelId] }),
  });
  const override = useMutation({
    mutationFn: (id: string) => client.overrideRisk(id, { likelihood: 2, impact: 2, reason: "Compensating control in production WAF" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["risks", modelId] }),
  });
  return (
    <div className="page">
      <table className="table">
        <thead>
          <tr>
            <th>Risk</th>
            <th>Calculated</th>
            <th>Final</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td>{String(r.title)}</td>
              <td>{String(r.calculated_score)}</td>
              <td>{String(r.final_score)}</td>
              <td>{String(r.status)}</td>
              <td className="row">
                <button onClick={() => treat.mutate({ id: String(r.id), strategy: "mitigate" })}>Mitigate</button>
                <button onClick={() => override.mutate(String(r.id))}>Override 2×2</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Controls({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const verify = useMutation({
    mutationFn: (id: string) => client.verifyControl(id, "pass"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["controls", modelId] }),
  });
  return (
    <div className="page">
      <table className="table">
        <thead>
          <tr>
            <th>Control</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((c) => (
            <tr key={String(c.id)}>
              <td>{String(c.control_id)}</td>
              <td>{String(c.status)}</td>
              <td>
                <button className="primary" onClick={() => verify.mutate(String(c.id))}>Verify</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Reports({ modelId }: { modelId: string }) {
  const [kind, setKind] = useState("technical");
  const report = useMutation({ mutationFn: () => client.report(modelId, kind) });
  return (
    <div className="page">
      <div className="row">
        <select value={kind} onChange={(e) => setKind(e.target.value)} style={{ width: 200 }}>
          <option value="technical">Technical</option>
          <option value="executive">Executive</option>
        </select>
        <button className="primary" onClick={() => report.mutate()}>Generate</button>
      </div>
      {report.data?.body && <div className="pre">{report.data.body}</div>}
    </div>
  );
}

function Audit() {
  const q = useQuery({ queryKey: ["audit"], queryFn: client.audit });
  return (
    <div className="page">
      <table className="table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Action</th>
            <th>Resource</th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((e) => (
            <tr key={String(e.id)}>
              <td>{String(e.created_at)}</td>
              <td>{String(e.action)}</td>
              <td>{String(e.resource_type)} {String(e.resource_id ?? "")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function safeJson(raw: string) {
  try {
    const v = JSON.parse(raw) as { text?: string };
    return v.text ?? raw;
  } catch {
    return raw;
  }
}
