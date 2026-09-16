import * as Tabs from "@radix-ui/react-tabs";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import type { AuthUser, Candidate, Issue } from "../api";
import { client } from "../api";
import ArchitectureCanvas from "../canvas/ArchitectureCanvas";
import { affectedIdsForRecord, parseAffectedIds } from "../canvas/graph";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { EXAMPLE_MODEL, evidenceText, nextTransition, prettyStatus } from "../lib/copy";
import { useUi, type WorkspaceTab } from "../store";

const TABS: { id: WorkspaceTab; label: string; breakBefore?: boolean; primary?: boolean }[] = [
  { id: "canvas", label: "Canvas", primary: true },
  { id: "candidates", label: "Review", primary: true },
  { id: "threats", label: "Threats", breakBefore: true },
  { id: "scenarios", label: "Scenarios" },
  { id: "risks", label: "Risks" },
  { id: "controls", label: "Controls" },
  { id: "findings", label: "Findings" },
  { id: "remediation", label: "Remediation" },
  { id: "runs", label: "Runs", breakBefore: true },
  { id: "revisions", label: "Revisions" },
  { id: "libraries", label: "Libraries" },
  { id: "reports", label: "Reports" },
  { id: "audit", label: "Audit" },
];

export default function WorkspacePage({ user }: { user: AuthUser }) {
  const { modelId = "" } = useParams();
  const qc = useQueryClient();
  const tab = useUi((s) => s.tab);
  const setTab = useUi((s) => s.setTab);
  const toast = useUi((s) => s.toast);
  const setExtraCommands = useUi((s) => s.setExtraCommands);
  const setIssues = useUi((s) => s.setIssues);
  const model = useQuery({ queryKey: ["model", modelId], queryFn: () => client.model(modelId) });
  const validate = useMutation({
    mutationFn: () => client.validate(modelId),
    onSuccess: (data) => {
      setIssues(data.issues);
      const errors = data.issues.filter((i) => i.level === "error");
      toast(errors.length === 0 ? "Model is valid to analyze" : `${errors.length} validation errors`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const analyze = useMutation({
    mutationFn: () => client.analyze(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      if (tab !== "canvas") setTab("candidates");
      toast(tab === "canvas" ? "Analysis finished. Marks updated on the diagram." : "Analysis finished");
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
  const applyTemplate = useMutation({
    mutationFn: () => client.applyTemplate(modelId, "tmpl-rest-api"),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast("REST API template applied");
    },
    onError: (err: Error) => toast(err.message),
  });
  const step = nextTransition(String(model.data?.status ?? "draft"));
  const transition = useMutation({
    mutationFn: (status: string) => client.transition(modelId, status),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast("Model status updated");
    },
    onError: (err: Error) => toast(err.message),
  });

  const locked = Boolean(model.data?.architecture_locked);
  const analyzeRun = analyze.mutate;
  const validateRun = validate.mutate;
  const exampleRun = loadExample.mutate;
  const lockRun = lock.mutate;
  const templateRun = applyTemplate.mutate;
  useEffect(() => {
    setExtraCommands([
      { id: "analyze", label: "Analyze this model", run: () => analyzeRun() },
      { id: "validate", label: "Validate this model", run: () => validateRun() },
      { id: "example", label: "Load example architecture", run: () => exampleRun() },
      { id: "template", label: "Apply REST API template", run: () => templateRun() },
      {
        id: "lock",
        label: locked ? "Unlock architecture" : "Lock architecture",
        run: () => lockRun(),
      },
    ]);
    return () => setExtraCommands([]);
  }, [analyzeRun, exampleRun, lockRun, locked, setExtraCommands, templateRun, validateRun]);

  return (
    <Shell user={user} title={String(model.data?.name ?? "Threat model")}>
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
          <div className="workspace-chrome">
            <Tabs.List className="workspace-tabs" aria-label="Model views">
              {TABS.flatMap((t) => [
                t.breakBefore ? <span key={`${t.id}-break`} className="tab-break" aria-hidden="true" /> : null,
                <Tabs.Trigger key={t.id} value={t.id} className={t.primary ? "tab-primary" : undefined}>
                  {t.label}
                </Tabs.Trigger>,
              ])}
            </Tabs.List>
            <div className="toolstrip">
              <span className="chip">{prettyStatus(String(model.data?.status ?? "draft"))}</span>
              {step && (
                <button className="btn" onClick={() => transition.mutate(step.next)} disabled={transition.isPending}>
                  {step.label}
                </button>
              )}
              <button className="btn" onClick={() => lock.mutate()} disabled={lock.isPending}>
                {locked ? "Unlock" : "Lock"}
              </button>
              <button className="btn" onClick={() => validate.mutate()} disabled={validate.isPending}>
                Validate
              </button>
              <button className="btn btn-primary" onClick={() => analyze.mutate()} disabled={analyze.isPending}>
                {analyze.isPending ? "Analyzing…" : "Analyze"}
              </button>
            </div>
          </div>
          <Tabs.Content className="workspace-panel" value="canvas">
            <ArchitectureCanvas
              modelId={modelId}
              locked={locked}
              profile={typeof model.data?.profile === "string" ? model.data.profile : null}
              onKitChange={(kit) => {
                void client.patchModel(modelId, { profile: kit }).then(
                  () => {
                    void qc.invalidateQueries({ queryKey: ["model", modelId] });
                  },
                  (err: Error) => toast(err.message),
                );
              }}
            />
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
          <Tabs.Content className="workspace-panel" value="remediation">
            <Remediation modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="runs">
            <RecordTable
              modelId={modelId}
              queryKey="runs"
              loader={client.runs}
              empty="Run Analyze to create an analysis history."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="revisions">
            <Revisions modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="libraries">
            <Libraries />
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

function IssueStrip({ issues }: { issues: Issue[] }) {
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  if (issues.length === 0) {
    return (
      <div className="kicker" style={{ padding: "8px 16px" }}>
        Validation passed. The model can be analyzed.
      </div>
    );
  }
  return (
    <div className="kicker" style={{ padding: "8px 16px", display: "flex", flexWrap: "wrap", gap: 8 }}>
      {issues.map((issue, index) => (
        <button
          key={`${issue.code}-${issue.path ?? index}`}
          className="btn"
          type="button"
          onClick={() => {
            if (!issue.path) return;
            setFocusIds([issue.path]);
            setTab("canvas");
          }}
        >
          {issue.level} {issue.code}
        </button>
      ))}
    </div>
  );
}

function Candidates({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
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
            <button
              className="btn"
              onClick={() => {
                setFocusIds(parseAffectedIds(selected.affected_element_ids_json));
                setTab("canvas");
              }}
            >
              Show on canvas
            </button>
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
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const catalog = { threats: threats.data ?? [] };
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
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const focusIds = affectedIdsForRecord(row, catalog);
            return (
            <tr key={String(row.id)}>
              <td>{String(row.title ?? row.control_id ?? row.id)}</td>
              <td>{String(row.severity ?? row.final_score ?? "")}</td>
              <td>{prettyStatus(String(row.status ?? ""))}</td>
              <td>
                {focusIds.length > 0 ? (
                  <button
                    className="btn"
                    onClick={() => {
                      setFocusIds(focusIds);
                      setTab("canvas");
                    }}
                  >
                    Show on canvas
                  </button>
                ) : null}
              </td>
            </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Risks({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const q = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const catalog = { threats: threats.data ?? [] };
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
      <RiskMatrix items={q.data ?? []} />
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
                {affectedIdsForRecord(r, catalog).length > 0 && (
                  <button
                    className="btn"
                    onClick={() => {
                      setFocusIds(affectedIdsForRecord(r, catalog));
                      setTab("canvas");
                    }}
                  >
                    Show on canvas
                  </button>
                )}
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
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const q = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const catalog = { threats: threats.data ?? [] };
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
                {affectedIdsForRecord(c, catalog).length > 0 && (
                  <button
                    className="btn"
                    onClick={() => {
                      setFocusIds(affectedIdsForRecord(c, catalog));
                      setTab("canvas");
                    }}
                  >
                    Show on canvas
                  </button>
                )}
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
  const qc = useQueryClient();
  const [kind, setKind] = useState("technical");
  const toast = useUi((s) => s.toast);
  const listed = useQuery({ queryKey: ["reports", modelId], queryFn: () => client.reports(modelId) });
  const report = useMutation({
    mutationFn: () => client.report(modelId, kind),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["reports", modelId] });
      toast("Report generated");
    },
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
      {(listed.data ?? []).length > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>Kind</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {(listed.data ?? []).map((r) => (
              <tr key={String(r.id)}>
                <td>{String(r.kind ?? r.id)}</td>
                <td className="mono">{String(r.created_at ?? "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!report.data && (listed.data ?? []).length === 0 && (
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

function RiskMatrix({ items }: { items: Array<Record<string, unknown>> }) {
  const cells = Array.from({ length: 5 }, (_, impact) =>
    Array.from({ length: 5 }, (_, likelihood) =>
      items.filter(
        (r) =>
          Number(r.final_likelihood ?? r.calculated_likelihood) === likelihood + 1 &&
          Number(r.final_impact ?? r.calculated_impact) === 5 - impact,
      ).length,
    ),
  );
  return (
    <div>
      <p className="kicker">Cell counts use the final score after any override. Likelihood increases right; impact increases up.</p>
      <div className="matrix" role="img" aria-label="Risk matrix">
        {cells.flatMap((row, y) =>
          row.map((count, x) => (
            <div key={`${x}-${y}`} className={`matrix-cell ${count ? "hot" : ""}`}>
              {count || ""}
            </div>
          )),
        )}
      </div>
    </div>
  );
}

function Remediation({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const q = useQuery({ queryKey: ["remediation", modelId], queryFn: () => client.remediation(modelId) });
  const patch = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => client.patchRemediation(id, status),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Remediation updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="page">
      {q.isLoading && <div className="busy">Loading remediation…</div>}
      {!q.isLoading && (q.data ?? []).length === 0 && (
        <div className="empty">Accept a finding-backed threat to open a remediation task.</div>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Task</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((t) => (
            <tr key={String(t.id)}>
              <td>{String(t.title)}</td>
              <td>{prettyStatus(String(t.status))}</td>
              <td>
                {String(t.status) === "open" && (
                  <button className="btn" onClick={() => patch.mutate({ id: String(t.id), status: "done" })}>
                    Mark done
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Revisions({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const revisions = useQuery({ queryKey: ["revisions", modelId], queryFn: () => client.revisions(modelId) });
  const snapshots = useQuery({ queryKey: ["snapshots", modelId], queryFn: () => client.snapshots(modelId) });
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const snapshot = useMutation({
    mutationFn: () => client.createSnapshot(modelId, `snapshot-${Date.now()}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["snapshots", modelId] });
      toast("Named snapshot created");
    },
    onError: (err: Error) => toast(err.message),
  });
  const restore = useMutation({
    mutationFn: (id: string) => client.restoreSnapshot(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      toast("Snapshot restored");
    },
    onError: (err: Error) => toast(err.message),
  });
  const diff = useQuery({
    queryKey: ["diff", modelId, from, to],
    queryFn: () => client.diff(modelId, from, to),
    enabled: Boolean(from && to),
  });
  return (
    <div className="page">
      <div className="row">
        <button className="btn btn-primary" onClick={() => snapshot.mutate()} disabled={snapshot.isPending}>
          Create snapshot
        </button>
        <select value={from} onChange={(e) => setFrom(e.target.value)} aria-label="Diff from revision">
          <option value="">From revision</option>
          {(revisions.data ?? []).map((r) => (
            <option key={String(r.id)} value={String(r.id)}>
              r{String(r.revision_number)}
            </option>
          ))}
        </select>
        <select value={to} onChange={(e) => setTo(e.target.value)} aria-label="Diff to revision">
          <option value="">To revision</option>
          {(revisions.data ?? []).map((r) => (
            <option key={String(r.id)} value={String(r.id)}>
              r{String(r.revision_number)}
            </option>
          ))}
        </select>
      </div>
      {diff.data && (
        <p className="kicker">
          Added {Array.isArray(diff.data.added_elements) ? diff.data.added_elements.length : 0} elements,
          removed {Array.isArray(diff.data.removed_elements) ? diff.data.removed_elements.length : 0}.
        </p>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Revision</th>
            <th>Summary</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody>
          {(revisions.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td className="mono">{String(r.revision_number)}</td>
              <td>{String(r.summary ?? "")}</td>
              <td className="mono">{String(r.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="table">
        <thead>
          <tr>
            <th>Snapshot</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(snapshots.data ?? []).map((s) => (
            <tr key={String(s.id)}>
              <td>{String(s.name)}</td>
              <td>
                <button className="btn" onClick={() => restore.mutate(String(s.id))}>
                  Restore
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Libraries() {
  const threats = useQuery({ queryKey: ["libraries"], queryFn: client.libraries });
  const controls = useQuery({ queryKey: ["control-catalog"], queryFn: client.controlCatalog });
  return (
    <div className="page">
      <h2 className="display" style={{ fontSize: 22 }}>
        Threat library
      </h2>
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Severity</th>
            <th>STRIDE</th>
          </tr>
        </thead>
        <tbody>
          {(threats.data ?? []).map((t) => (
            <tr key={String(t.library_id)}>
              <td>{String(t.name)}</td>
              <td>{String(t.severity)}</td>
              <td>{String(t.stride)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2 className="display" style={{ fontSize: 22 }}>
        Control catalog
      </h2>
      <table className="table">
        <thead>
          <tr>
            <th>Control</th>
            <th>Description</th>
          </tr>
        </thead>
        <tbody>
          {(controls.data ?? []).map((c) => (
            <tr key={String(c.control_id)}>
              <td className="mono">{String(c.control_id)}</td>
              <td>{String(c.description ?? c.name)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
