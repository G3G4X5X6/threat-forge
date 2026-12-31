import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate, prettyStatus, statusChipClass } from "../../lib/copy";
import { findingWorkspaceHref } from "../../lib/inbox";
import { useUi } from "../../store";

export default function FindingsSection() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [statusFilter, setStatusFilter] = useState("unfinished");
  const [query, setQuery] = useState("");
  const findings = useQuery({ queryKey: ["findings-inbox"], queryFn: client.findingsInbox });
  const patchFinding = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      client.patchFinding(id, { status }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["findings-inbox"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Finding updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const visibleFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (findings.data ?? []).filter((row) => {
      const status = String(row.status);
      if (statusFilter === "unfinished") {
        if (status !== "open" && status !== "in_progress") return false;
      } else if (statusFilter !== "all" && status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return [row.title, row.project_name, row.model_name, row.severity, row.status, row.source]
        .map((v) => String(v ?? "").toLowerCase())
        .some((v) => v.includes(q));
    });
  }, [findings.data, query, statusFilter]);

  return (
    <section>
      <div className="row toolbar">
        <select
          className="status-select"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Finding status filter"
        >
          <option value="unfinished">Unfinished</option>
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
              {!findings.isLoading && visibleFindings.length === 0 ? (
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
  );
}
