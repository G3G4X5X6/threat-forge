import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function AccessSection() {
  return (
    <>
      <RolesPanel />
      <TokensPanel />
    </>
  );
}

function RolesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const roles = useQuery({ queryKey: ["roles"], queryFn: client.roles });
  const permissions = useQuery({ queryKey: ["permissions"], queryFn: client.permissions });
  const [name, setName] = useState("contractor");
  const [selected, setSelected] = useState<string[]>(["project.read", "model.read"]);
  const create = useMutation({
    mutationFn: () =>
      client.createRole({
        name,
        description: "Custom project role",
        permissions: selected,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["roles"] });
      toast("Custom role created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const toggle = (key: string) => {
    setSelected((prev) => (prev.includes(key) ? prev.filter((item) => item !== key) : [...prev, key]));
  };
  const catalog = permissions.data ?? [];
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Roles</h2>
      <form
        className="stack form-narrow"
        onSubmit={(e) => {
          e.preventDefault();
          if (!name.trim()) {
            toast("Role name is required", "error");
            return;
          }
          if (selected.length === 0) {
            toast("Pick at least one permission", "error");
            return;
          }
          create.mutate();
        }}
      >
        <label className="field field-md">
          <span>Name</span>
          <input className="search" value={name} onChange={(e) => setName(e.target.value)} aria-label="Role name" />
        </label>
        <fieldset className="stack">
          <legend className="kicker">Permissions</legend>
          {permissions.isError && (
            <QueryError
              message={(permissions.error as Error).message}
              onRetry={() => void permissions.refetch()}
            />
          )}
          {permissions.isLoading && (
            <div className="busy" role="status" aria-busy="true">
              Loading permissions…
            </div>
          )}
          <div className="stack" style={{ maxHeight: 220, overflow: "auto" }}>
            {catalog.map((row) => {
              const key = String(row.key ?? "");
              if (!key) return null;
              return (
                <label key={key} className="row" style={{ gap: 8, alignItems: "flex-start" }}>
                  <input
                    type="checkbox"
                    checked={selected.includes(key)}
                    onChange={() => toggle(key)}
                    aria-label={`Permission ${key}`}
                  />
                  <span>
                    <span className="mono">{key}</span>
                    {row.description ? <span className="kicker"> — {String(row.description)}</span> : null}
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>
        <button className="btn" type="submit" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create custom role"}
        </button>
      </form>
      {roles.isError && (
        <QueryError message={(roles.error as Error).message} onRetry={() => void roles.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Scope</th>
          </tr>
        </thead>
        <tbody>
          {roles.isLoading && (
            <tr>
              <td colSpan={2} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading roles…</span>
              </td>
            </tr>
          )}
          {!roles.isLoading && (roles.data ?? []).length === 0 && (
            <tr>
              <td colSpan={2} className="empty-row">No custom roles yet.</td>
            </tr>
          )}
          {(roles.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td>{String(r.name)}</td>
              <td>{r.organization_id ? "organization" : "system"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function TokensPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: client.tokens });
  const [name, setName] = useState("ci");
  const [revealed, setRevealed] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => client.createToken(name),
    onSuccess: (data) => {
      setRevealed(data.token);
      void qc.invalidateQueries({ queryKey: ["tokens"] });
      toast("Token created — copy it now");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => client.revokeToken(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["tokens"] });
      toast("Token revoked");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">API tokens</h2>
      <p className="kicker">Tokens are shown once at creation. Only hashes are stored.</p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Token name" />
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create token"}
        </button>
      </form>
      {revealed && (
        <p className="pre mono">
          {revealed}
        </p>
      )}
      {tokens.isError && (
        <QueryError message={(tokens.error as Error).message} onRetry={() => void tokens.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Created</th>
            <th scope="col">Last used</th>
            <th scope="col"></th>
          </tr>
        </thead>
        <tbody>
          {tokens.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading API tokens…</span>
              </td>
            </tr>
          )}
          {!tokens.isLoading && (tokens.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No API tokens yet.</td>
            </tr>
          )}
          {(tokens.data ?? []).map((t) => (
            <tr key={String(t.id)}>
              <td>{String(t.name)}</td>
              <td className="mono">{String(t.created_at)}</td>
              <td className="mono">{String(t.last_used_at ?? "never")}</td>
              <td>
                <button
                  className="btn btn-danger"
                  type="button"
                  disabled={revoke.isPending}
                  onClick={() => {
                    if (!window.confirm("Revoke this API token? Requests using it will start failing.")) return;
                    revoke.mutate(String(t.id));
                  }}
                >
                  {revoke.isPending ? "Revoking…" : "Revoke"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}
