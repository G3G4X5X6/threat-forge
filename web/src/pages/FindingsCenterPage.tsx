import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { prettyStatus } from "../lib/copy";
import { candidateReviewHref, controlWorkspaceHref, findingWorkspaceHref, remediationWorkspaceHref } from "../lib/inbox";
import { useUi } from "../store";

export default function FindingsCenterPage({ user }: { user: AuthUser }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [statusFilter, setStatusFilter] = useState("open");
  const [query, setQuery] = useState("");
  const [assigneeFilter, setAssigneeFilter] = useState("");
  const candidates = useQuery({
    queryKey: ["candidates-inbox", assigneeFilter.trim()],
    queryFn: () => client.candidatesInbox(assigneeFilter),
  });
  const controls = useQuery({ queryKey: ["controls-inbox"], queryFn: client.controlsInbox });
  const findings = useQuery({ queryKey: ["findings-inbox"], queryFn: client.findingsInbox });
  const remediation = useQuery({
    queryKey: ["remediation-inbox"],
    queryFn: client.remediationInbox,
  });
  const patchFinding = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      client.patchFinding(id, { status }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["findings-inbox"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Finding updated");
    },
    onError: (err: Error) => toast(err.message),
  });

  const visibleFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (findings.data ?? []).filter((row) => {
      if (statusFilter !== "all" && String(row.status) !== statusFilter) return false;
      if (!q) return true;
      return [row.title, row.project_name, row.model_name, row.severity, row.status, row.source]
        .map((v) => String(v ?? "").toLowerCase())
        .some((v) => v.includes(q));
    });
  }, [findings.data, query, statusFilter]);

  const openRemediation = useMemo(
    () => (remediation.data ?? []).filter((row) => String(row.status) === "open"),
    [remediation.data],
  );

  return (
    <Shell user={user}>
      <div className="page">
        <div className="page-head">
          <div>
            <h1 className="display">Findings Center</h1>
            <p className="kicker">
              Organization queue for candidates awaiting review, controls still needing verification, findings, and open remediation.
            </p>
          </div>
        </div>

        <section id="candidates">
        <h2 className="display" style={{ fontSize: 22 }}>
          Candidates
        </h2>
        <p className="kicker">Pending rule hits waiting for a human decision on the model.</p>
        <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
          <input
            className="search"
            style={{ maxWidth: 280 }}
            value={assigneeFilter}
            onChange={(e) => setAssigneeFilter(e.target.value)}
            placeholder="Assignee"
            aria-label="Candidate assignee filter"
          />
        </div>
        {candidates.isError && (
          <QueryError
            message={(candidates.error as Error).message}
            onRetry={() => void candidates.refetch()}
          />
        )}
        {candidates.isLoading && <div className="busy">Loading candidates…</div>}
        {!candidates.isLoading && !candidates.isError && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Assignee</th>
                  <th>Project</th>
                  <th>Model</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(candidates.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={8} className="muted">
                      No candidates waiting for review.
                    </td>
                  </tr>
                ) : (
                  (candidates.data ?? []).map((row) => {
                    const href = candidateReviewHref(String(row.model_id), String(row.id));
                    return (
                      <tr key={String(row.id)}>
                        <td>{String(row.title)}</td>
                        <td>
                          <span className="chip">{prettyStatus(String(row.severity))}</span>
                        </td>
                        <td className="mono">{String(row.rule_id)}</td>
                        <td>{String(row.assignee ?? "—")}</td>
                        <td>{String(row.project_name)}</td>
                        <td>
                          <Link className="model-name-link" to={href}>
                            {String(row.model_name)}
                          </Link>
                        </td>
                        <td className="mono">{String(row.updated_at ?? "").slice(0, 19)}</td>
                        <td>
                          <Link className="btn" to={href}>
                            Open
                          </Link>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
        </section>

        <section id="controls">
          <h2 className="display" style={{ fontSize: 22 }}>
            Controls
          </h2>
          <p className="kicker">Implementations that are not yet verified or marked not applicable.</p>
          {controls.isError && (
            <QueryError
              message={(controls.error as Error).message}
              onRetry={() => void controls.refetch()}
            />
          )}
          {controls.isLoading && <div className="busy">Loading controls…</div>}
          {!controls.isLoading && !controls.isError && (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Control</th>
                    <th>Status</th>
                    <th>Owner</th>
                    <th>Project</th>
                    <th>Model</th>
                    <th>Updated</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {(controls.data ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={7} className="muted">
                        No controls waiting for verification.
                      </td>
                    </tr>
                  ) : (
                    (controls.data ?? []).map((row) => {
                      const href = controlWorkspaceHref(String(row.model_id), String(row.id));
                      return (
                        <tr key={String(row.id)}>
                          <td className="mono">{String(row.control_id)}</td>
                          <td>
                            <span className="chip">{prettyStatus(String(row.status))}</span>
                          </td>
                          <td>{String(row.owner ?? "—")}</td>
                          <td>{String(row.project_name)}</td>
                          <td>
                            <Link className="model-name-link" to={href}>
                              {String(row.model_name)}
                            </Link>
                          </td>
                          <td className="mono">{String(row.updated_at ?? "").slice(0, 19)}</td>
                          <td>
                            <Link className="btn" to={href}>
                              Open
                            </Link>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Finding status filter"
          >
            <option value="open">Open</option>
            <option value="in_progress">In progress</option>
            <option value="resolved">Resolved</option>
            <option value="accepted_risk">Accepted risk</option>
            <option value="closed">Closed</option>
            <option value="all">All statuses</option>
          </select>
          <input
            className="search"
            style={{ maxWidth: 280 }}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter findings"
            aria-label="Filter findings"
          />
        </div>

        {findings.isError && (
          <QueryError
            message={(findings.error as Error).message}
            onRetry={() => void findings.refetch()}
          />
        )}
        {findings.isLoading && <div className="busy">Loading findings…</div>}
        {!findings.isLoading && !findings.isError && (
          <div className="table-wrap" id="findings">
            <table className="table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Project</th>
                  <th>Model</th>
                  <th>Remediation</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {visibleFindings.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="muted">
                      No findings match this filter.
                    </td>
                  </tr>
                ) : (
                  visibleFindings.map((row) => {
                    const href = findingWorkspaceHref(String(row.model_id), String(row.id));
                    return (
                    <tr key={String(row.id)}>
                      <td>{String(row.title)}</td>
                      <td>
                        <span className="chip">{prettyStatus(String(row.severity))}</span>
                      </td>
                      <td>
                        <select
                          value={String(row.status)}
                          aria-label={`Status for ${String(row.title)}`}
                          disabled={patchFinding.isPending}
                          onChange={(e) =>
                            patchFinding.mutate({ id: String(row.id), status: e.target.value })
                          }
                        >
                          <option value="open">open</option>
                          <option value="in_progress">in_progress</option>
                          <option value="resolved">resolved</option>
                          <option value="accepted_risk">accepted_risk</option>
                          <option value="closed">closed</option>
                        </select>
                      </td>
                      <td>{prettyStatus(String(row.source ?? ""))}</td>
                      <td>{String(row.project_name)}</td>
                      <td>
                        <Link className="model-name-link" to={href}>
                          {String(row.model_name)}
                        </Link>
                      </td>
                      <td>{Number(row.open_remediation) || 0} open</td>
                      <td className="mono">{String(row.updated_at ?? "").slice(0, 19)}</td>
                      <td>
                        <Link className="btn" to={href}>
                          Open
                        </Link>
                      </td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}

        <h2 className="display" style={{ fontSize: 22, marginTop: 28 }}>
          Open remediation
        </h2>
        <p className="kicker">Tasks still marked open across all models.</p>
        {remediation.isError && (
          <QueryError
            message={(remediation.error as Error).message}
            onRetry={() => void remediation.refetch()}
          />
        )}
        {remediation.isLoading && <div className="busy">Loading remediation…</div>}
        {!remediation.isLoading && !remediation.isError && (
          <div className="table-wrap" id="remediation">
            <table className="table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>Finding</th>
                  <th>Project</th>
                  <th>Model</th>
                  <th>Due</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {openRemediation.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="muted">
                      No open remediation tasks.
                    </td>
                  </tr>
                ) : (
                  openRemediation.map((row) => {
                    const href = remediationWorkspaceHref(String(row.model_id), String(row.id));
                    return (
                    <tr key={String(row.id)}>
                      <td>{String(row.title)}</td>
                      <td>{String(row.finding_title)}</td>
                      <td>{String(row.project_name)}</td>
                      <td>
                        <Link className="model-name-link" to={href}>
                          {String(row.model_name)}
                        </Link>
                      </td>
                      <td className="mono">{String(row.due_at ?? "—").slice(0, 10)}</td>
                      <td className="mono">{String(row.updated_at ?? "").slice(0, 19)}</td>
                      <td>
                        <Link className="btn" to={href}>
                          Open
                        </Link>
                      </td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Shell>
  );
}
