import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate, prettyStatus, statusChipClass } from "../../lib/copy";
import { controlWorkspaceHref } from "../../lib/inbox";

export default function ControlsSection() {
  const controls = useQuery({ queryKey: ["controls-inbox"], queryFn: client.controlsInbox });
  return (
    <section>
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
              {!controls.isLoading && (controls.data ?? []).length === 0 ? (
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
  );
}
