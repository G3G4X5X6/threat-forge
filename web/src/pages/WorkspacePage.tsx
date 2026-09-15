import * as Tabs from "@radix-ui/react-tabs";
import * as Tooltip from "@radix-ui/react-tooltip";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useParams } from "react-router-dom";
import type { AuthUser, Candidate, Issue } from "../api";
import { client } from "../api";
import ArchitectureCanvas from "../canvas/ArchitectureCanvas";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { EXAMPLE_MODEL, evidenceText, prettyStatus } from "../lib/copy";
import { useUi, type WorkspaceTab } from "../store";

const TABS: { id: WorkspaceTab; label: string }[] = [
  { id: "canvas", label: "Canvas" },
  { id: "candidates", label: "Review" },
  { id: "threats", label: "Threats" },
  { id: "scenarios", label: "Scenarios" },
  { id: "risks", label: "Risks" },
  { id: "controls", label: "Controls" },
  { id: "findings", label: "Findings" },
  { id: "reports", label: "Reports" },
  { id: "audit", label: "Audit" },
];

export default function WorkspacePage({ user }: { user: AuthUser }) {
  const { modelId = "" } = useParams();
  const qc = useQueryClient();
  const tab = useUi((s) => s.tab);
  const setTab = useUi((s) => s.setTab);
  const toast = useUi((s) => s.toast);
  const setCommandOpen = useUi((s) => s.setCommandOpen);
  const setExtraCommands = useUi((s) => s.setExtraCommands);
  const model = useQuery({ queryKey: ["model", modelId], queryFn: () => client.model(modelId) });
  const validate = useMutation({
    mutationFn: () => client.validate(modelId),
    onSuccess: (data) => {
      const errors = data.issues.filter((i) => i.level === "error");
      toast(errors.length === 0 ? "Model is valid to analyze" : `${errors.length} validation errors`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const analyze = useMutation({
    mutationFn: () => client.analyze(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      setTab("candidates");
      toast("Analysis finished");
    },
    onError: (err: Error) => toast(err.message),
  });
  const loadExample = useMutation({
    mutationFn: () => client.importModel(modelId, EXAMPLE_MODEL),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      toast("Example architecture loaded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const lock = useMutation({
    mutationFn: () => (model.data?.architecture_locked ? client.unlock(modelId) : client.lock(modelId)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast(model.data?.architecture_locked ? "Architecture unlocked" : "Architecture locked");
    },
    onError: (err: Error) => toast(err.message),
  });

  const locked = Boolean(model.data?.architecture_locked);
  const analyzeRun = analyze.mutate;
  const validateRun = validate.mutate;
  const exampleRun = loadExample.mutate;
  const lockRun = lock.mutate;
  useEffect(() => {
    setExtraCommands([
      { id: "analyze", label: "Analyze this model", run: () => analyzeRun() },
      { id: "validate", label: "Validate this model", run: () => validateRun() },
      { id: "example", label: "Load example architecture", run: () => exampleRun() },
      {
        id: "lock",
        label: locked ? "Unlock architecture" : "Lock architecture",
        run: () => lockRun(),
      },
    ]);
    return () => setExtraCommands([]);
  }, [analyzeRun, exampleRun, lockRun, locked, setExtraCommands, validateRun]);

  return (
    <Shell
      user={user}
      title={String(model.data?.name ?? "Threat model")}
      actions={
        <>
          <Tip label="Open command palette (⌘K)">
            <button className="btn" onClick={() => setCommandOpen(true)}>
              Commands
            </button>
          </Tip>
          <Tip label="Import the sample DFD">
            <button className="btn" onClick={() => loadExample.mutate()} disabled={loadExample.isPending}>
              Load example
            </button>
          </Tip>
          <button className="btn" onClick={() => lock.mutate()} disabled={lock.isPending}>
            {locked ? "Unlock architecture" : "Lock architecture"}
          </button>
          <button className="btn" onClick={() => validate.mutate()} disabled={validate.isPending}>
            Validate
          </button>
          <button className="btn btn-primary" onClick={() => analyze.mutate()} disabled={analyze.isPending}>
            {analyze.isPending ? "Analyzing…" : "Analyze"}
          </button>
        </>
      }
    >
      <div className="workspace">
        {model.isError && (
          <QueryError message={(model.error as Error).message} onRetry={() => void model.refetch()} />
        )}
        {validate.data && <IssueStrip issues={validate.data.issues} />}
        <Tabs.Root
          className="workspace-tabs-root"
          value={tab}
          onValueChange={(value) => setTab(value as WorkspaceTab)}
        >
          <Tabs.List className="workspace-tabs" aria-label="Model views">
            {TABS.map((t) => (
              <Tabs.Trigger key={t.id} value={t.id}>
                {t.label}
              </Tabs.Trigger>
            ))}
          </Tabs.List>
          <Tabs.Content className="workspace-panel" value="canvas">
            <ArchitectureCanvas modelId={modelId} locked={locked} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="candidates">
            <Candidates modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="threats">
            <RecordTable
              modelId={modelId}
              queryKey="threats"
              loader={client.threats}
              empty="No accepted threats yet. Review candidates first."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="scenarios">
            <RecordTable
              modelId={modelId}
              queryKey="scenarios"
              loader={client.scenarios}
              empty="Scenarios appear when a candidate is accepted."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="risks">
            <Risks modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="controls">
            <Controls modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="findings">
            <RecordTable
              modelId={modelId}
              queryKey="findings"
              loader={client.findings}
              empty="Findings are created from accepted threats."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="reports">
            <Reports modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="audit">
            <Audit />
          </Tabs.Content>
        </Tabs.Root>
      </div>
    </Shell>
  );
}

function Tip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content className="tip" sideOffset={6}>
          {label}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

function IssueStrip({ issues }: { issues: Issue[] }) {
  if (issues.length === 0) {
    return (
      <div className="kicker" style={{ padding: "8px 16px" }}>
        Validation passed. The model can be analyzed.
      </div>
    );
  }
  return (
    <div className="kicker" style={{ padding: "8px 16px" }}>
      {issues.map((i) => `${i.level} ${i.code}: ${i.message}`).join("  |  ")}
    </div>
  );
}

function Candidates({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const [filter, setFilter] = useState("");
  const q = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const act = useMutation({
    mutationFn: ({ id, action, reason }: { id: string; action: "accept" | "reject" | "suppress"; reason?: string }) => {
      if (action === "accept") return client.accept(id);
      if (action === "reject") return client.reject(id, reason ?? "false positive");
      return client.suppress(id, reason ?? "tracked elsewhere");
    },
    onSuccess: (_, vars) => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      toast(vars.action === "accept" ? "Candidate accepted as a threat" : `Candidate ${vars.action}ed`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const rows = useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (q.data ?? []).filter(
      (c) =>
        c.title.toLowerCase().includes(query) ||
        c.rule_id.toLowerCase().includes(query) ||
        c.severity.toLowerCase().includes(query),
    );
  }, [filter, q.data]);
  const selected = rows.find((c) => c.id === selectedId) ?? rows[0];

  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }

  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <input
          className="search"
          style={{ maxWidth: 360 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by title, rule, or severity"
        />
        {q.isLoading && <div className="busy">Loading candidates…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">No candidates. Draw architecture, then run Analyze.</div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Candidate</th>
                <th>Rule</th>
                <th>Severity</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c: Candidate) => (
                <tr
                  key={c.id}
                  data-clickable="true"
                  data-selected={c.id === selected?.id}
                  onClick={() => setSelectedId(c.id)}
                >
                  <td>{c.title}</td>
                  <td className="mono">{c.rule_id}</td>
                  <td>
                    <span className={`chip chip-${c.severity}`}>{c.severity}</span>
                  </td>
                  <td>{prettyStatus(c.status)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <aside className="inspector">
        {!selected && <div className="empty">Select a candidate to read its evidence.</div>}
        {selected && (
          <>
            <h3 className="display" style={{ margin: 0, fontSize: 22 }}>
              {selected.title}
            </h3>
            <div className="mono kicker">{selected.rule_id}</div>
            <p>{evidenceText(selected.evidence_json)}</p>
            {selected.status === "candidate" && (
              <div className="row">
                <button className="btn btn-primary" onClick={() => act.mutate({ id: selected.id, action: "accept" })}>
                  Accept
                </button>
                <button className="btn" onClick={() => act.mutate({ id: selected.id, action: "reject" })}>
                  Reject
                </button>
                <button className="btn" onClick={() => act.mutate({ id: selected.id, action: "suppress" })}>
                  Suppress
                </button>
              </div>
            )}
          </>
        )}
      </aside>
    </div>
  );
}

function RecordTable({
  modelId,
  queryKey,
  loader,
  empty,
}: {
  modelId: string;
  queryKey: string;
  loader: (id: string) => Promise<Array<Record<string, unknown>>>;
  empty: string;
}) {
  const [filter, setFilter] = useState("");
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  const rows = useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (q.data ?? []).filter((row) => JSON.stringify(row).toLowerCase().includes(query));
  }, [filter, q.data]);
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="page">
      <input className="search" style={{ maxWidth: 360 }} value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter" />
      {q.isLoading && <div className="busy">Loading…</div>}
      {!q.isLoading && rows.length === 0 && <div className="empty">{empty}</div>}
      <table className="table">
        <thead>
          <tr>
            <th>Title</th>
            <th>Severity / score</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={String(row.id)}>
              <td>{String(row.title ?? row.control_id ?? row.id)}</td>
              <td>{String(row.severity ?? row.final_score ?? "")}</td>
              <td>{prettyStatus(String(row.status ?? ""))}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Risks({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const q = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const treat = useMutation({
    mutationFn: ({ id, strategy }: { id: string; strategy: string }) => client.treatRisk(id, strategy),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      toast("Treatment recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const override = useMutation({
    mutationFn: (id: string) =>
      client.overrideRisk(id, {
        likelihood: 2,
        impact: 2,
        reason: "Compensating control in production WAF",
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      toast("Risk override saved; original score kept");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="page">
      {q.isLoading && <div className="busy">Loading risks…</div>}
      {!q.isLoading && (q.data ?? []).length === 0 && (
        <div className="empty">No risks yet. Accept a candidate to create a scored risk.</div>
      )}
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
              <td>{prettyStatus(String(r.status))}</td>
              <td className="row">
                <button className="btn" onClick={() => treat.mutate({ id: String(r.id), strategy: "mitigate" })}>
                  Mitigate
                </button>
                <button className="btn" onClick={() => override.mutate(String(r.id))}>
                  Override 2×2
                </button>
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
  const toast = useUi((s) => s.toast);
  const q = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const verify = useMutation({
    mutationFn: (id: string) => client.verifyControl(id, "pass"),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      toast("Control verified");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="page">
      {q.isLoading && <div className="busy">Loading controls…</div>}
      {!q.isLoading && (q.data ?? []).length === 0 && (
        <div className="empty">No control implementations yet. Accepting a candidate can attach recommended controls.</div>
      )}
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
              <td className="mono">{String(c.control_id)}</td>
              <td>{prettyStatus(String(c.status))}</td>
              <td>
                <button className="btn btn-primary" onClick={() => verify.mutate(String(c.id))}>
                  Verify
                </button>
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
  const toast = useUi((s) => s.toast);
  const report = useMutation({
    mutationFn: () => client.report(modelId, kind),
    onSuccess: () => toast("Report generated"),
    onError: (err: Error) => toast(err.message),
  });
  return (
    <div className="page">
      <div className="row">
        <select value={kind} onChange={(e) => setKind(e.target.value)} style={{ width: 200 }}>
          <option value="technical">Technical report</option>
          <option value="executive">Executive report</option>
        </select>
        <button className="btn btn-primary" onClick={() => report.mutate()} disabled={report.isPending}>
          Generate report
        </button>
      </div>
      {report.data?.body && <div className="pre">{report.data.body}</div>}
      {!report.data && (
        <div className="empty">Reports bind to the current model revision and latest analysis run.</div>
      )}
    </div>
  );
}

function Audit() {
  const q = useQuery({ queryKey: ["audit"], queryFn: client.audit });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="page">
      {q.isLoading && <div className="busy">Loading audit events…</div>}
      {!q.isLoading && (q.data ?? []).length === 0 && (
        <div className="empty">No audit events for this organization yet.</div>
      )}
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
              <td className="mono">{String(e.created_at)}</td>
              <td>{String(e.action)}</td>
              <td>
                {String(e.resource_type)} {String(e.resource_id ?? "")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
