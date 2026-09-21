import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { prettyStatus } from "../../lib/copy";
import { useUi } from "../../store";

export default function UsersSection() {
  return <UsersPanel />;
}

function UsersPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const users = useQuery({ queryKey: ["users"], queryFn: client.users });
  const [email, setEmail] = useState("analyst@example.com");
  const [password, setPassword] = useState("password123");
  const [name, setName] = useState("Analyst");
  const [role, setRole] = useState("member");
  const invite = useMutation({
    mutationFn: () =>
      client.inviteUser({ email, password, display_name: name, role }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast("User invited");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Users</h2>
      {users.isError && (
        <QueryError message={(users.error as Error).message} onRetry={() => void users.refetch()} />
      )}
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          invite.mutate();
        }}
      >
        <input className="search field-md" value={email} onChange={(e) => setEmail(e.target.value)} aria-label="Invite email" />
        <input className="search field-sm" value={name} onChange={(e) => setName(e.target.value)} aria-label="Display name" />
        <input className="search field-sm" type="password" value={password} onChange={(e) => setPassword(e.target.value)} aria-label="Temporary password" />
        <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">
          <option value="member">member</option>
          <option value="viewer">viewer</option>
          <option value="security_engineer">security engineer</option>
          <option value="admin">admin</option>
        </select>
        <button className="btn btn-primary" type="submit" disabled={invite.isPending}>
          {invite.isPending ? "Inviting…" : "Invite user"}
        </button>
      </form>
      {users.isError && (
        <QueryError message={(users.error as Error).message} onRetry={() => void users.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Email</th>
            <th scope="col">Name</th>
            <th scope="col">Role</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {users.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading users…</span>
              </td>
            </tr>
          )}
          {!users.isLoading && (users.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No users yet.</td>
            </tr>
          )}
          {(users.data ?? []).map((u) => (
            <tr key={String(u.id)}>
              <td>{String(u.email)}</td>
              <td>{String(u.display_name)}</td>
              <td className="mono">{String(u.role_id)}</td>
              <td>{prettyStatus(String(u.status))}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}
