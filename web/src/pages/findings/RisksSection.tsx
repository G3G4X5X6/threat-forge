import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate, prettyStatus, riskScoreText, statusChipClass } from "../../lib/copy";
import { riskWorkspaceHref } from "../../lib/inbox";

/// An acceptance is expired once its review date is before today, compared as text the way the
/// release gate and the technical report compare it, so a `YYYY-MM-DD` date stays valid through
/// that UTC day and an RFC3339 timestamp on that day is still current.
export function expiredAcceptanceDate(
  status: unknown,
  acceptExpiresAt: unknown,
  today: string = new Date().toISOString().slice(0, 10),
): string | null {
  if (status !== "accepted" || typeof acceptExpiresAt !== "string") return null;
  const expires = acceptExpiresAt.trim();
  if (!expires || !(expires < today)) return null;
  return expires;
}

export default function RisksSection() {
  const risks = useQuery({ queryKey: ["risks-inbox"], queryFn: client.risksInbox });
  return (
    <section>
      {risks.isError && (
        <QueryError
          message={(risks.error as Error).message}
          onRetry={() => void risks.refetch()}
        />
      )}
      {!risks.isError && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Title</th>
                <th scope="col">Status</th>
                <th scope="col">Score</th>
                <th scope="col">Method</th>
                <th scope="col">Project</th>
                <th scope="col">Model</th>
                <th scope="col">Updated</th>
                <th scope="col" />
              </tr>
            </thead>
            <tbody>
              {risks.isLoading && (
                <tr>
                  <td colSpan={8} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading…</span>
                  </td>
                </tr>
              )}
              {(risks.data ?? []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="empty-row">
                    No open risks waiting for treatment, and no expired acceptances.
                  </td>
                </tr>
              ) : (
                (risks.data ?? []).map((row) => {
                  const href = riskWorkspaceHref(String(row.model_id), String(row.id));
                  const method = String(row.scoring_method ?? "dread");
                  const score = riskScoreText(method, Number(row.final_score));
                  const expiredOn = expiredAcceptanceDate(row.status, row.accept_expires_at);
                  return (
                    <tr key={String(row.id)}>
                      <td>{String(row.title)}</td>
                      <td>
                        <span className={statusChipClass(row.status)}>{expiredOn
                          ? `accepted (expired ${expiredOn})`
                          : prettyStatus(String(row.status))}</span>
                      </td>
                      <td className="mono">{score}</td>
                      <td className="mono">{method}</td>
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
