import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { prettyStatus } from "../lib/copy";
import { useUi } from "../store";

export default function AdminPage({ user }: { user: AuthUser }) {
  return (
    <Shell user={user} title="Administration">
      <div className="page">
        <div>
          <h1 className="display">Organization controls</h1>
          <p className="kicker">
            Tokens are shown once at creation. Only hashes are stored.
          </p>
        </div>
        <UsersPanel />
        <TeamsPanel />
        <TokensPanel />
        <RolesPanel />
        <RiskModelsPanel />
        <CatalogPanel />
        <TaxonomyPanel />
      </div>
    </Shell>
  );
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
    onError: (err: Error) => toast(err.message),
  });
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Users
      </h2>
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
        <input className="search" style={{ width: 200 }} value={email} onChange={(e) => setEmail(e.target.value)} aria-label="Invite email" />
        <input className="search" style={{ width: 140 }} value={name} onChange={(e) => setName(e.target.value)} aria-label="Display name" />
        <input className="search" style={{ width: 140 }} type="password" value={password} onChange={(e) => setPassword(e.target.value)} aria-label="Temporary password" />
        <select value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">
          <option value="member">member</option>
          <option value="viewer">viewer</option>
          <option value="security_engineer">security engineer</option>
          <option value="admin">admin</option>
        </select>
        <button className="btn btn-primary" type="submit" disabled={invite.isPending}>
          Invite user
        </button>
      </form>
      <table className="table">
        <thead>
          <tr>
            <th>Email</th>
            <th>Name</th>
            <th>Role</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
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
    </section>
  );
}

function TeamsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const teams = useQuery({ queryKey: ["teams"], queryFn: client.teams });
  const users = useQuery({ queryKey: ["users"], queryFn: client.users });
  const [name, setName] = useState("Security");
  const create = useMutation({
    mutationFn: () => client.createTeam(name),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["teams"] });
      toast("Team created");
    },
    onError: (err: Error) => toast(err.message),
  });
  const add = useMutation({
    mutationFn: ({ teamId, userId }: { teamId: string; userId: string }) =>
      client.addTeamMember(teamId, userId),
    onSuccess: () => toast("Member added"),
    onError: (err: Error) => toast(err.message),
  });
  const firstUser = users.data?.[0] ? String(users.data[0].id) : "";
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Teams
      </h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search" style={{ width: 200 }} value={name} onChange={(e) => setName(e.target.value)} aria-label="Team name" />
        <button className="btn" type="submit" disabled={create.isPending}>
          Create team
        </button>
      </form>
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(teams.data ?? []).map((t) => (
            <tr key={String(t.id)}>
              <td>{String(t.name)}</td>
              <td>
                <button
                  className="btn"
                  disabled={!firstUser || add.isPending}
                  onClick={() => add.mutate({ teamId: String(t.id), userId: firstUser })}
                >
                  Add first user
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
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
    onError: (err: Error) => toast(err.message),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => client.revokeToken(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["tokens"] });
      toast("Token revoked");
    },
    onError: (err: Error) => toast(err.message),
  });
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        API tokens
      </h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search" style={{ width: 180 }} value={name} onChange={(e) => setName(e.target.value)} aria-label="Token name" />
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          Create token
        </button>
      </form>
      {revealed && (
        <p className="mono" style={{ wordBreak: "break-all" }}>
          {revealed}
        </p>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Created</th>
            <th>Last used</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(tokens.data ?? []).map((t) => (
            <tr key={String(t.id)}>
              <td>{String(t.name)}</td>
              <td className="mono">{String(t.created_at)}</td>
              <td className="mono">{String(t.last_used_at ?? "never")}</td>
              <td>
                <button className="btn btn-danger" onClick={() => revoke.mutate(String(t.id))}>
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function RolesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const roles = useQuery({ queryKey: ["roles"], queryFn: client.roles });
  const [name, setName] = useState("contractor");
  const create = useMutation({
    mutationFn: () =>
      client.createRole({
        name,
        description: "Custom project role",
        permissions: ["project.read", "model.read"],
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["roles"] });
      toast("Custom role created");
    },
    onError: (err: Error) => toast(err.message),
  });
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Roles
      </h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search" style={{ width: 180 }} value={name} onChange={(e) => setName(e.target.value)} aria-label="Role name" />
        <button className="btn" type="submit" disabled={create.isPending}>
          Create custom role
        </button>
      </form>
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Scope</th>
          </tr>
        </thead>
        <tbody>
          {(roles.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td>{String(r.name)}</td>
              <td>{r.organization_id ? "organization" : "system"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function RiskModelsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const models = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const create = useMutation({
    mutationFn: () =>
      client.createRiskModel({
        name: "Compact 3x3",
        version: "1.0.0",
        definition: { likelihood: [1, 2, 3], impact: [1, 2, 3] },
        is_default: false,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast("Risk model added");
    },
    onError: (err: Error) => toast(err.message),
  });
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Risk models
      </h2>
      <p className="kicker">Default scoring is 5×5. Additional matrices can be stored per organization.</p>
      <button className="btn" onClick={() => create.mutate()} disabled={create.isPending}>
        Add 3×3 model
      </button>
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Version</th>
            <th>Default</th>
          </tr>
        </thead>
        <tbody>
          {(models.data ?? []).map((m) => (
            <tr key={String(m.id)}>
              <td>{String(m.name)}</td>
              <td>{String(m.version)}</td>
              <td>{m.is_default ? "yes" : "no"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function CatalogPanel() {
  const packs = useQuery({ queryKey: ["rule-packs"], queryFn: client.rulePacks });
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: client.plugins });
  const [packFilter, setPackFilter] = useState("");
  const visiblePacks = (packs.data ?? []).filter((p) => {
    const q = packFilter.trim().toLowerCase();
    if (!q) return true;
    return [p.name, p.pack_id, p.version, p.status]
      .map((v) => String(v ?? "").toLowerCase())
      .some((v) => v.includes(q));
  });
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Rule packs
      </h2>
      <p className="kicker">
        Published pack versions available to Analyze. Packs are immutable once published; editing stays out of
        v1 scope.
      </p>
      <div className="row" style={{ marginBottom: 10 }}>
        <input
          className="search"
          style={{ maxWidth: 260 }}
          value={packFilter}
          onChange={(e) => setPackFilter(e.target.value)}
          placeholder="Filter rule packs"
          aria-label="Filter rule packs"
        />
      </div>
      {packs.isError && (
        <QueryError message={(packs.error as Error).message} onRetry={() => void packs.refetch()} />
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Pack</th>
            <th>ID</th>
            <th>Version</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {visiblePacks.length === 0 ? (
            <tr>
              <td colSpan={4} className="muted">
                No rule packs match this filter.
              </td>
            </tr>
          ) : (
            visiblePacks.map((p) => (
              <tr key={String(p.id)}>
                <td>{String(p.name)}</td>
                <td className="mono">{String(p.pack_id)}</td>
                <td>{String(p.version)}</td>
                <td>
                  <span className="chip">{prettyStatus(String(p.status))}</span>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>

      <h2 className="display" style={{ fontSize: 22, marginTop: 28 }}>
        Plugins
      </h2>
      <p className="kicker">Plugins start with no network, filesystem, process or database capabilities.</p>
      <table className="table">
        <thead>
          <tr>
            <th>Plugin</th>
            <th>Capabilities</th>
          </tr>
        </thead>
        <tbody>
          {(plugins.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={2} className="muted">
                No plugins registered.
              </td>
            </tr>
          ) : (
            (plugins.data ?? []).map((p) => (
              <tr key={String(p.id)}>
                <td>
                  {String(p.name)} <span className="mono">{String(p.version)}</span>
                </td>
                <td>
                  {Array.isArray(p.capabilities) && p.capabilities.length
                    ? p.capabilities.join(", ")
                    : "none"}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </section>
  );
}

function TaxonomyPanel() {
  const taxonomy = useQuery({ queryKey: ["taxonomy"], queryFn: () => client.taxonomy() });
  const [scheme, setScheme] = useState("");
  const rows = (taxonomy.data ?? []).filter((item) => {
    if (!scheme) return true;
    return String(item.scheme) === scheme;
  });
  const schemes = Array.from(
    new Set((taxonomy.data ?? []).map((item) => String(item.scheme))),
  ).sort();
  return (
    <section className="admin-block">
      <h2 className="display" style={{ fontSize: 22 }}>
        Taxonomy catalog
      </h2>
      <p className="kicker">
        Built-in STRIDE, CWE, CAPEC, and OWASP references used when mapping library threats and formal
        threats.
      </p>
      <div className="row" style={{ marginBottom: 10 }}>
        <select
          aria-label="Filter taxonomy scheme"
          value={scheme}
          onChange={(e) => setScheme(e.target.value)}
        >
          <option value="">All schemes</option>
          {schemes.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      {taxonomy.isError && (
        <QueryError
          message={(taxonomy.error as Error).message}
          onRetry={() => void taxonomy.refetch()}
        />
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Scheme</th>
            <th>Key</th>
            <th>Name</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={3} className="muted">
                No taxonomy items match this filter.
              </td>
            </tr>
          ) : (
            rows.map((item) => (
              <tr key={String(item.id)}>
                <td>{String(item.scheme)}</td>
                <td className="mono">{String(item.key)}</td>
                <td>{String(item.name)}</td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </section>
  );
}
