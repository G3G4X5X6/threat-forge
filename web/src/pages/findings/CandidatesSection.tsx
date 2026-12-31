import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate, prettyStatus, statusChipClass } from "../../lib/copy";
import { candidateReviewHref } from "../../lib/inbox";

export default function CandidatesSection() {
  const [assigneeFilter, setAssigneeFilter] = useState("");
  const candidates = useQuery({
    queryKey: ["candidates-inbox", assigneeFilter.trim()],
    queryFn: () => client.candidatesInbox(assigneeFilter),
  });
  return (
    <section>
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
              {!candidates.isLoading && (candidates.data ?? []).length === 0 ? (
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
  );
}
