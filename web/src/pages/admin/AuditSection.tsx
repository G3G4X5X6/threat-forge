import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { AuthUser } from "../../api";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { formatDate } from "../../lib/copy";

export default function AuditSection({ user }: { user: AuthUser }) {
  return <OrgAuditPanel user={user} />;
}

function OrgAuditPanel({ user }: { user: AuthUser }) {
  const canRead = user.permissions.includes("audit.read");
  const [action, setAction] = useState("");
  const [resourceType, setResourceType] = useState("");
  const q = useQuery({
    queryKey: ["org-audit", action.trim(), resourceType.trim()],
    queryFn: () => client.audit(action, resourceType),
    enabled: canRead,
  });
  if (!canRead) {
    return (
      <section className="admin-block" id="organization-audit">
        <h2 className="display panel-title">Organization audit</h2>
        <p className="kicker">Requires `audit.read` to list organization-wide events.</p>
      </section>
    );
  }
  return (
    <section className="admin-block" id="organization-audit">
      <h2 className="display panel-title">Organization audit</h2>
      <p className="kicker">
        Tenant-scoped events across models. Exact action and resource type filters match the API.
      </p>
      <div className="row toolbar">
        <input
          className="search filter-input"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="Action"
          aria-label="Org audit action filter"
        />
        <input
          className="search filter-input"
          value={resourceType}
          onChange={(e) => setResourceType(e.target.value)}
          placeholder="Resource type"
          aria-label="Org audit resource type filter"
        />
      </div>
      {q.isError && (
        <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Action</th>
            <th scope="col">Resource</th>
          </tr>
        </thead>
        <tbody>
          {q.isLoading && (
            <tr>
              <td colSpan={3} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading audit events…</span>
              </td>
            </tr>
          )}
          {!q.isLoading && !q.isError && (q.data ?? []).length === 0 && (
            <tr>
              <td colSpan={3} className="empty-row">No organization audit events match these filters.</td>
            </tr>
          )}
          {(q.data ?? []).map((e) => (
            <tr key={String(e.id)}>
              <td className="mono">{formatDate(e.created_at)}</td>
              <td>{String(e.action)}</td>
              <td>
                {String(e.resource_type)} {String(e.resource_id ?? "")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}
