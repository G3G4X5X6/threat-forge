import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { Link } from "react-router-dom";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate } from "../../lib/copy";
import { remediationWorkspaceHref } from "../../lib/inbox";

export default function RemediationSection() {
  const remediation = useQuery({
    queryKey: ["remediation-inbox"],
    queryFn: client.remediationInbox,
  });
  const openRemediation = useMemo(
    () => (remediation.data ?? []).filter((row) => String(row.status) === "open"),
    [remediation.data],
  );
  return (
    <section>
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
  );
}
