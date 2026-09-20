import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { formatDate, prettyStatus, statusChipClass } from "../lib/copy";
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
    onError: (err: Error) => toast(err.message, "error"),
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
        <h2 className="display panel-title">
          Candidates
        </h2>
        <p className="kicker">Pending rule hits waiting for a human decision on the model.</p>
        <div className="row toolbar">
          <input
            className="search filter-input"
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
        {!candidates.isError && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Rule</th>
                  <th scope="col">Assignee</th>
                  <th scope="col">Project</th>
                  <th scope="col">Model</th>
                  <th scope="col">Updated</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {candidates.isLoading && (
                  <tr>
                    <td colSpan={8} className="empty-row">
                      <span className="busy" role="status" aria-busy="true">Loading…</span>
                    </td>
                  </tr>
                )}
                {(candidates.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={8} className="empty-row">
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
                          <span className={statusChipClass(row.severity)}>{prettyStatus(String(row.severity))}</span>
                        </td>
                        <td className="mono">{String(row.rule_id)}</td>
                        <td>{String(row.assignee ?? "—")}</td>
                        <td>{String(row.project_name)}</td>
                        <td>
                          <Link className="model-name-link" to={href}>
                            {String(row.model_name)}
                          </Link>
                        </td>
                        <td className="mono">{formatDate(row.updated_at)}</td>
                        <td className="table-actions">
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
          <h2 className="display panel-title">
            Controls
          </h2>
          <p className="kicker">Implementations that are not yet verified or marked not applicable.</p>
          {controls.isError && (
            <QueryError
              message={(controls.error as Error).message}
              onRetry={() => void controls.refetch()}
            />
          )}
          {!controls.isError && (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Control</th>
                    <th scope="col">Status</th>
                    <th scope="col">Owner</th>
                    <th scope="col">Project</th>
                    <th scope="col">Model</th>
                    <th scope="col">Updated</th>
                    <th scope="col" />
                  </tr>
                </thead>
                <tbody>
                  {controls.isLoading && (
                  <tr>
                    <td colSpan={7} className="empty-row">
                      <span className="busy" role="status" aria-busy="true">Loading…</span>
                    </td>
                  </tr>
                )}
                {(controls.data ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={7} className="empty-row">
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
                            <span className={statusChipClass(row.status)}>{prettyStatus(String(row.status))}</span>
                          </td>
                          <td>{String(row.owner ?? "—")}</td>
                          <td>{String(row.project_name)}</td>
                          <td>
                            <Link className="model-name-link" to={href}>
                              {String(row.model_name)}
                            </Link>
                          </td>
                          <td className="mono">{formatDate(row.updated_at)}</td>
                          <td className="table-actions">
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

        <section id="findings">
        <h2 className="display panel-title">Findings</h2>
        <p className="kicker">Accepted threats and imported SARIF results, newest first.</p>
        <div className="row toolbar">
          <select
            className="status-select"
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
            className="search filter-input"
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
        {!findings.isError && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Finding</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Source</th>
                  <th scope="col">Project</th>
                  <th scope="col">Model</th>
                  <th scope="col">Remediation</th>
                  <th scope="col">Updated</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {findings.isLoading && (
                  <tr>
                    <td colSpan={9} className="empty-row">
                      <span className="busy" role="status" aria-busy="true">Loading…</span>
                    </td>
                  </tr>
                )}
                {visibleFindings.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="empty-row">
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
                        <span className={statusChipClass(row.severity)}>{prettyStatus(String(row.severity))}</span>
                      </td>
                      <td>
                        <select
                          className="status-select"
                          value={String(row.status)}
                          aria-label={`Status for ${String(row.title)}`}
                          disabled={patchFinding.isPending}
                          onChange={(e) =>
                            patchFinding.mutate({ id: String(row.id), status: e.target.value })
                          }
                        >
                          <option value="open">Open</option>
                          <option value="in_progress">In progress</option>
                          <option value="resolved">Resolved</option>
                          <option value="accepted_risk">Accepted risk</option>
                          <option value="closed">Closed</option>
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
                      <td className="mono">{formatDate(row.updated_at)}</td>
                      <td className="table-actions">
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

        <section id="remediation">
        <h2 className="display panel-title">Open remediation</h2>
        <p className="kicker">Tasks still marked open across all models.</p>
        {remediation.isError && (
          <QueryError
            message={(remediation.error as Error).message}
            onRetry={() => void remediation.refetch()}
          />
        )}
        {!remediation.isError && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Task</th>
                  <th scope="col">Finding</th>
                  <th scope="col">Project</th>
                  <th scope="col">Model</th>
                  <th scope="col">Due</th>
                  <th scope="col">Updated</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {remediation.isLoading && (
                  <tr>
                    <td colSpan={7} className="empty-row">
                      <span className="busy" role="status" aria-busy="true">Loading…</span>
                    </td>
                  </tr>
                )}
                {openRemediation.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="empty-row">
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
                      <td className="mono">{formatDate(row.due_at)}</td>
                      <td className="mono">{formatDate(row.updated_at)}</td>
                      <td className="table-actions">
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
      </div>
    </Shell>
  );
}
