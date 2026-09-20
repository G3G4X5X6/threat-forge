import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { formatDate, prettyStatus } from "../lib/copy";
import { useRecordSnapshot } from "../lib/record-snapshot";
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
        <OrganizationPanel />
        <UsersPanel />
        <TeamsPanel />
        <TokensPanel />
        <RolesPanel />
        <RiskModelsPanel />
        <CatalogPanel />
        <RuleVersionsPanel />
        <LibrariesPanel />
        <TaxonomyPanel />
        <ReportTemplatesPanel />
        <AttackCatalogPanel />
        <RetentionPanel />
        <OrgAuditPanel user={user} />
      </div>
    </Shell>
  );
}

function OrganizationPanel() {
  const toast = useUi((s) => s.toast);
  const [name, setName] = useState("");
  const rename = useMutation({
    mutationFn: () => client.renameOrganization(name),
    onSuccess: (org) => {
      toast(`Organization renamed to ${String(org.name)}`);
      setName("");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Organization
      </h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          rename.mutate();
        }}
      >
        <input
          className="search field-xl"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="New organization name"
          aria-label="Organization name"
          required
        />
        <button className="btn btn-primary" type="submit" disabled={rename.isPending || !name.trim()}>
          {rename.isPending ? "Renaming…" : "Rename"}
        </button>
      </form>
    </section>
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Teams
      </h2>
      <p className="kicker">
        Teams group people for organization and reporting. Membership grants no permissions — access
        comes from a user&apos;s organization role and any project or model override.
      </p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Team name" />
        <button className="btn" type="submit" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create team"}
        </button>
      </form>
      {teams.isError && (
        <QueryError message={(teams.error as Error).message} onRetry={() => void teams.refetch()} />
      )}
      {users.isError && (
        <QueryError message={(users.error as Error).message} onRetry={() => void users.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Team</th>
            <th scope="col">Members</th>
          </tr>
        </thead>
        <tbody>
          {teams.isLoading && (
            <tr>
              <td colSpan={2} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading teams…</span>
              </td>
            </tr>
          )}
          {!teams.isLoading && (teams.data ?? []).length === 0 && (
            <tr>
              <td colSpan={2} className="empty-row">No teams yet.</td>
            </tr>
          )}
          {(teams.data ?? []).map((t) => (
            <TeamRow
              key={String(t.id)}
              teamId={String(t.id)}
              teamName={String(t.name)}
              users={users.data ?? []}
            />
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function TeamRow({
  teamId,
  teamName,
  users,
}: {
  teamId: string;
  teamName: string;
  users: Array<Record<string, unknown>>;
}) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const members = useQuery({
    queryKey: ["team-members", teamId],
    queryFn: () => client.teamMembers(teamId),
  });
  const [pick, setPick] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: ["team-members", teamId] });
  const add = useMutation({
    mutationFn: (userId: string) => client.addTeamMember(teamId, userId),
    onSuccess: () => {
      setPick("");
      refresh();
      toast("Member added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (userId: string) => client.removeTeamMember(teamId, userId),
    onSuccess: () => {
      refresh();
      toast("Member removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const rows = members.data ?? [];
  const memberIds = new Set(rows.map((row) => String(row.user_id)));
  const options = users.filter((user) => !memberIds.has(String(user.id)));

  return (
    <tr>
      <td>{teamName}</td>
      <td>
        {members.isLoading && <span className="kicker">Loading…</span>}
        {!members.isLoading && rows.length === 0 && <span className="kicker">No members</span>}
        {rows.map((row) => (
          <div className="row-sm" key={String(row.user_id)}>
            <span>
              {String(row.display_name ?? row.email)}{" "}
              <span className="kicker">{String(row.email ?? "")}</span>
            </span>
            <button
              className="btn btn-danger"
              type="button"
              disabled={remove.isPending}
              onClick={() => remove.mutate(String(row.user_id))}
              aria-label={`Remove ${String(row.email ?? row.user_id)} from ${teamName}`}
            >
              {remove.isPending ? "Removing…" : "Remove"}
            </button>
          </div>
        ))}
        <div className="row-sm row-tight">
          <select
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            aria-label={`Add a member to ${teamName}`}
          >
            <option value="">Select user</option>
            {options.map((user) => (
              <option key={String(user.id)} value={String(user.id)}>
                {String(user.display_name ?? user.email)}
              </option>
            ))}
          </select>
          <button
            className="btn"
            type="button"
            disabled={!pick || add.isPending}
            onClick={() => add.mutate(pick)}
          >
            {add.isPending ? "Adding…" : "Add member"}
          </button>
        </div>
      </td>
    </tr>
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
      <h2 className="display panel-title">
        API tokens
      </h2>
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Roles
      </h2>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Role name" />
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

function RiskModelsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const models = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const [asDefault, setAsDefault] = useState(false);
  const create = useMutation({
    mutationFn: () =>
      client.createRiskModel({
        name: "Compact 3x3",
        version: "1.0.0",
        definition: { likelihood: [1, 2, 3], impact: [1, 2, 3] },
        is_default: asDefault,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast(asDefault ? "3×3 model added and set as default" : "Risk model added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const setDefault = useMutation({
    mutationFn: (id: string) => client.setDefaultRiskModel(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast("Default risk model updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Risk models
      </h2>
      <p className="kicker">
        Organization default drives accept scoring, risk override, and analysis run version labels. Global 5×5
        remains the fallback when no org default is set.
      </p>
      <div className="row">
        <button className="btn btn-primary" onClick={() => create.mutate()} disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add 3×3 model"}
        </button>
        <label className="check">
          <input
            type="checkbox"
            checked={asDefault}
            onChange={(e) => setAsDefault(e.target.checked)}
          />
          Set as organization default on create
        </label>
      </div>
      {models.isError && (
        <QueryError message={(models.error as Error).message} onRetry={() => void models.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Version</th>
            <th scope="col">Default</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {models.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading risk models…</span>
              </td>
            </tr>
          )}
          {!models.isLoading && (models.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No risk models yet.</td>
            </tr>
          )}
          {(models.data ?? []).map((m) => (
            <tr key={String(m.id)}>
              <td>{String(m.name)}</td>
              <td>{String(m.version)}</td>
              <td>{m.is_default ? "yes" : "no"}</td>
              <td>
                {m.organization_id && !m.is_default ? (
                  <button
                    className="btn"
                    type="button"
                    disabled={setDefault.isPending}
                    onClick={() => setDefault.mutate(String(m.id))}
                  >
                    {setDefault.isPending ? "Setting…" : "Set default"}
                  </button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function CatalogPanel() {
  const packs = useQuery({ queryKey: ["rule-packs"], queryFn: client.rulePacks });
  const controlPacks = useQuery({ queryKey: ["control-packs"], queryFn: client.controlPacks });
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
      <h2 className="display panel-title">
        Rule packs
      </h2>
      <p className="kicker">
        Published pack versions available to Analyze. Packs are immutable once published; editing stays out of
        v1 scope.
      </p>
      <div className="row toolbar">
        <input
          className="search filter-input"
          value={packFilter}
          onChange={(e) => setPackFilter(e.target.value)}
          placeholder="Filter rule packs"
          aria-label="Filter rule packs"
        />
      </div>
      {packs.isError && (
        <QueryError message={(packs.error as Error).message} onRetry={() => void packs.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Pack</th>
            <th scope="col">ID</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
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
      </div>

      <h2 className="display panel-title-sub">
        Control packs
      </h2>
      <p className="kicker">Immutable published control pack versions seeded for the control catalog.</p>
      {controlPacks.isError && (
        <QueryError
          message={(controlPacks.error as Error).message}
          onRetry={() => void controlPacks.refetch()}
        />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Pack</th>
            <th scope="col">ID</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {(controlPacks.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={4} className="muted">
                No control packs registered.
              </td>
            </tr>
          ) : (
            (controlPacks.data ?? []).map((p) => (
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
      </div>

      <h2 className="display panel-title-sub">
        Plugins
      </h2>
      <p className="kicker">
        Built-in plus optional manifests under the data-dir plugins folder. Denied capabilities are stripped.
      </p>
      {plugins.isError && (
        <QueryError message={(plugins.error as Error).message} onRetry={() => void plugins.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Plugin</th>
            <th scope="col">Capabilities</th>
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
      </div>
    </section>
  );
}

function RuleVersionsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const versions = useQuery({ queryKey: ["rule-versions"], queryFn: () => client.ruleVersions() });
  const projects = useQuery({ queryKey: ["projects"], queryFn: client.projects });
  const [packId, setPackId] = useState("core");
  const [ruleId, setRuleId] = useState("org.sample");
  const [version, setVersion] = useState("1.0.0");
  const [name, setName] = useState("Org sample rule");
  const [projectId, setProjectId] = useState("");
  const [modelId, setModelId] = useState("");
  const [simHits, setSimHits] = useState<Array<Record<string, unknown>> | null>(null);
  const models = useQuery({
    queryKey: ["models", projectId],
    queryFn: () => client.models(projectId),
    enabled: Boolean(projectId),
  });
  const [yaml, setYaml] = useState(
    `id: org.sample
version: 1.0.0
name: Org sample rule
scope:
  primary: application
match:
  element_types: [application]
conditions:
  all:
    - expr: element.internet_exposed == true
threat:
  severity: low
  stride: information-disclosure
evidence:
  template: "{{element.name}} is internet exposed"
`,
  );
  const create = useMutation({
    mutationFn: () =>
      client.createRuleVersion({
        pack_id: packId,
        rule_id: ruleId,
        version,
        name,
        yaml_text: yaml,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-versions"] });
      toast("Draft rule version created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const publish = useMutation({
    mutationFn: (id: string) => client.publishRuleVersion(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-versions"] });
      toast("Rule version published");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const simulate = useMutation({
    mutationFn: () => client.simulateRule({ model_id: modelId, yaml_text: yaml }),
    onSuccess: (data) => {
      setSimHits(data.hits);
      toast(
        data.hit_count === 0
          ? "Simulate complete — no hits (not written to Review)"
          : `Simulate complete — ${data.hit_count} hit(s), read-only`,
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Rule versions
      </h2>
      <p className="kicker">
        Create draft YAML rules, then publish with <span className="mono">rule.publish</span>. Published org
        rules are merged into Analyze. Simulate runs the draft against a model without writing candidates.
      </p>
      <form
        className="stack toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <div className="row">
          <input className="search field-xs" value={packId} onChange={(e) => setPackId(e.target.value)} aria-label="Pack id" placeholder="pack_id" />
          <input className="search field-sm" value={ruleId} onChange={(e) => setRuleId(e.target.value)} aria-label="Rule id" placeholder="rule_id" />
          <input className="search field-xs" value={version} onChange={(e) => setVersion(e.target.value)} aria-label="Version" placeholder="version" />
          <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Rule name" placeholder="name" />
          <button className="btn btn-primary" type="submit" disabled={create.isPending}>
            {create.isPending ? "Saving…" : "Save draft"}
          </button>
        </div>
        <textarea
          className="mono rule-editor"
          value={yaml}
          onChange={(e) => setYaml(e.target.value)}
          aria-label="Rule YAML"
        />
        <div className="row">
          <select
            aria-label="Simulate project"
            value={projectId}
            onChange={(e) => {
              setProjectId(e.target.value);
              setModelId("");
              setSimHits(null);
            }}
          >
            <option value="">Project for simulate</option>
            {(projects.data ?? []).map((p) => (
              <option key={String(p.id)} value={String(p.id)}>
                {String(p.name)}
              </option>
            ))}
          </select>
          <select
            aria-label="Simulate threat model"
            value={modelId}
            onChange={(e) => {
              setModelId(e.target.value);
              setSimHits(null);
            }}
            disabled={!projectId}
          >
            <option value="">Threat model</option>
            {(models.data ?? []).map((m) => (
              <option key={String(m.id)} value={String(m.id)}>
                {String(m.name)}
              </option>
            ))}
          </select>
          <button
            className="btn"
            type="button"
            disabled={!modelId || simulate.isPending}
            onClick={() => simulate.mutate()}
          >
            {simulate.isPending ? "Simulating…" : "Simulate (read-only)"}
          </button>
        </div>
      </form>
      {simHits && (
        <div className="stack toolbar">
          <p className="kicker">
            Simulate results — read-only, not written to Review ({simHits.length} hit
            {simHits.length === 1 ? "" : "s"})
          </p>
          <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Rule</th>
                <th scope="col">Title</th>
                <th scope="col">Severity</th>
                <th scope="col">Affected</th>
              </tr>
            </thead>
            <tbody>
              {simHits.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No hits
                  </td>
                </tr>
              ) : (
                simHits.map((hit, idx) => (
                  <tr key={`${String(hit.rule_id)}-${idx}`}>
                    <td className="mono">{String(hit.rule_id)}</td>
                    <td>{String(hit.title)}</td>
                    <td>{String(hit.severity)}</td>
                    <td className="mono">
                      {Array.isArray(hit.affected_element_ids)
                        ? hit.affected_element_ids.map(String).join(", ")
                        : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          </div>
        </div>
      )}
      {versions.isError && (
        <QueryError
          message={(versions.error as Error).message}
          onRetry={() => void versions.refetch()}
        />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Rule</th>
            <th scope="col">Pack</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {(versions.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={5} className="muted">
                No rule versions yet.
              </td>
            </tr>
          ) : (
            (versions.data ?? []).map((row) => (
              <tr key={String(row.id)}>
                <td>
                  {String(row.name)} <span className="mono">{String(row.rule_id)}</span>
                </td>
                <td className="mono">{String(row.pack_id ?? "")}</td>
                <td>{String(row.version)}</td>
                <td>
                  <span className="chip">{prettyStatus(String(row.status))}</span>
                </td>
                <td>
                  {row.status === "draft" ? (
                    <button
                      className="btn"
                      type="button"
                      disabled={publish.isPending}
                      onClick={() => publish.mutate(String(row.id))}
                    >
                      {publish.isPending ? "Publishing…" : "Publish"}
                    </button>
                  ) : null}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function LibrariesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const libraries = useQuery({ queryKey: ["libraries"], queryFn: () => client.libraries() });
  const [libraryId, setLibraryId] = useState("org-threat");
  const [name, setName] = useState("Org threat");
  const [severity, setSeverity] = useState("medium");
  const create = useMutation({
    mutationFn: () =>
      client.createLibrary({
        library_id: libraryId,
        name,
        severity,
        stride: "spoofing",
        taxonomy: [{ scheme: "STRIDE", key: "spoofing" }],
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["libraries"] });
      toast("Library item created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Threat libraries
      </h2>
        <p className="kicker">Global items are seeded; organization items can be added here. Project-scoped items are created from a Workspace Libraries tab.</p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-sm" value={libraryId} onChange={(e) => setLibraryId(e.target.value)} aria-label="Library id" />
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Library name" />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
          <option value="low">low</option>
          <option value="medium">medium</option>
          <option value="high">high</option>
          <option value="critical">critical</option>
        </select>
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add org library item"}
        </button>
      </form>
      {libraries.isError && (
        <QueryError message={(libraries.error as Error).message} onRetry={() => void libraries.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">ID</th>
            <th scope="col">Scope</th>
            <th scope="col">Severity</th>
          </tr>
        </thead>
        <tbody>
          {libraries.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading libraries…</span>
              </td>
            </tr>
          )}
          {!libraries.isLoading && (libraries.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No library items yet.</td>
            </tr>
          )}
          {(libraries.data ?? []).map((row) => (
            <tr key={String(row.id ?? row.library_id)}>
              <td>{String(row.name)}</td>
              <td className="mono">{String(row.library_id)}</td>
              <td>{String(row.scope ?? "global")}</td>
              <td>{String(row.severity ?? "—")}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function TaxonomyPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const taxonomy = useQuery({ queryKey: ["taxonomy"], queryFn: () => client.taxonomy() });
  const [scheme, setScheme] = useState("");
  const [key, setKey] = useState("");
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => client.createTaxonomy({ key, name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["taxonomy"] });
      setKey("");
      setName("");
      toast("Custom taxonomy item created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const rows = (taxonomy.data ?? []).filter((item) => {
    if (!scheme) return true;
    return String(item.scheme) === scheme;
  });
  const schemes = Array.from(
    new Set((taxonomy.data ?? []).map((item) => String(item.scheme))),
  ).sort();
  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Taxonomy catalog
      </h2>
      <p className="kicker">
        Built-in STRIDE, CWE, CAPEC, OWASP, NIST, ISO, and ATT&CK references. Add Custom entries for org-specific
        mappings. Replace the Enterprise ATT&CK catalog from the ATT&amp;CK catalog card.
      </p>
      <form
        className="row toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input
          className="search field-sm"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder="custom-key"
          aria-label="Custom taxonomy key"
          required
        />
        <input
          className="search field-lg"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Display name"
          aria-label="Custom taxonomy name"
          required
        />
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add Custom"}
        </button>
      </form>
      <div className="row toolbar">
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
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Scheme</th>
            <th scope="col">Key</th>
            <th scope="col">Name</th>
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
      </div>
    </section>
  );
}

function ReportTemplatesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const templates = useQuery({
    queryKey: ["report-templates"],
    queryFn: client.reportTemplates,
  });
  const [kind, setKind] = useState("technical");
  const [format, setFormat] = useState("markdown");
  const selected =
    (templates.data ?? []).find(
      (row) => String(row.kind) === kind && String(row.format) === format,
    ) ?? null;
  const [name, setName] = useState("");
  const [body, setBody] = useState("");
  // Keyed on the template identity, not the row object: a refetch returns a new object for the
  // same template and must not reset an editor with unsaved text in it.
  const editing = useRecordSnapshot(
    selected,
    `${selected?.kind ?? ""}|${selected?.format ?? ""}|${selected?.updated_at ?? ""}|${selected?.source ?? ""}`,
  );
  useEffect(() => {
    if (!editing) return;
    setName(String(editing.name ?? ""));
    setBody(String(editing.body ?? ""));
  }, [editing]);

  const save = useMutation({
    mutationFn: () => client.upsertReportTemplate(kind, format, { name, body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["report-templates"] });
      toast("Report template saved");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const reset = useMutation({
    mutationFn: () => client.deleteReportTemplate(kind, format),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["report-templates"] });
      toast("Reverted to built-in template");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Report templates
      </h2>
      <p className="kicker">
        Organization overrides for technical/executive Markdown and HTML. Invalid MiniJinja is
        rejected. Delete restores the built-in template.
      </p>
      {templates.isError && (
        <QueryError
          message={(templates.error as Error).message}
          onRetry={() => void templates.refetch()}
        />
      )}
      <div className="row toolbar">
        <select aria-label="Report template kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="technical">technical</option>
          <option value="executive">executive</option>
        </select>
        <select
          aria-label="Report template format"
          value={format}
          onChange={(e) => setFormat(e.target.value)}
        >
          <option value="markdown">markdown</option>
          <option value="html">html</option>
        </select>
        <span className="chip">{String(selected?.source ?? "…")}</span>
      </div>
      <label className="field">
        <span>Name</span>
        <input className="search" value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="field">
        <span>Body</span>
        <textarea
          rows={12}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          className="mono"
        />
      </label>
      <div className="row">
        <button className="btn btn-primary" type="button" disabled={save.isPending} onClick={() => save.mutate()}>
          Save override
        </button>
        <button
          className="btn btn-danger"
          type="button"
          disabled={reset.isPending || selected?.source !== "organization"}
          onClick={() => {
            if (!window.confirm("Discard the organization override and revert to the built-in template?")) return;
            reset.mutate();
          }}
        >
          {reset.isPending ? "Reverting…" : "Revert to built-in"}
        </button>
      </div>
    </section>
  );
}

function AttackCatalogPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const catalog = useQuery({ queryKey: ["attack-catalog"], queryFn: client.attackCatalog });
  const upload = useMutation({
    mutationFn: (stix: unknown) => client.uploadAttackCatalog(stix),
    onSuccess: (meta) => {
      void qc.invalidateQueries({ queryKey: ["attack-catalog"] });
      void qc.invalidateQueries({ queryKey: ["taxonomy"] });
      toast(`ATT&CK ${meta.spec_version} imported (${meta.technique_count} techniques)`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block" id="attack-catalog">
      <h2 className="display panel-title">
        ATT&amp;CK catalog
      </h2>
      <p className="kicker">
        Instance-wide Enterprise catalog. Upload a STIX 2.1 bundle to replace it. No live MITRE fetch.
      </p>
      {catalog.isError && (
        <QueryError message={(catalog.error as Error).message} onRetry={() => void catalog.refetch()} />
      )}
      {catalog.data && (
        <p>
          spec {catalog.data.spec_version} · {catalog.data.tactic_count} tactics ·{" "}
          {catalog.data.technique_count} techniques · source {catalog.data.source}
        </p>
      )}
      <label className="field">
        <span>Replace the ATT&amp;CK catalog from a STIX bundle</span>
        <input
          type="file"
          accept=".json,application/json"
          disabled={upload.isPending}
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (!file) return;
            void file.text().then((text) => {
              try {
                upload.mutate(JSON.parse(text));
              } catch {
                toast("STIX bundle is not valid JSON");
              }
            });
          }}
        />
      </label>
      {upload.isPending && (
        <p className="busy" role="status" aria-busy="true">
          Replacing the ATT&amp;CK catalog…
        </p>
      )}
    </section>
  );
}

function RetentionPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const policy = useQuery({ queryKey: ["retention-policy"], queryFn: client.retentionPolicy });
  const [auditDays, setAuditDays] = useState("365");
  const [reportDays, setReportDays] = useState("365");
  const [jobDays, setJobDays] = useState("90");
  const [analysisDays, setAnalysisDays] = useState("365");
  const policyEdit = useRecordSnapshot(
    policy.data,
    `${policy.data?.updated_at ?? ""}|${policy.data?.audit_routine_days ?? ""}`,
  );
  useEffect(() => {
    if (!policyEdit) return;
    setAuditDays(String(policyEdit.audit_routine_days ?? 365));
    setReportDays(String(policyEdit.reports_days ?? 365));
    setJobDays(String(policyEdit.jobs_days ?? 90));
    setAnalysisDays(String(policyEdit.analysis_runs_days ?? 365));
  }, [policyEdit]);

  const save = useMutation({
    mutationFn: () =>
      client.updateRetentionPolicy({
        audit_routine_days: Number(auditDays),
        reports_days: Number(reportDays),
        jobs_days: Number(jobDays),
        analysis_runs_days: Number(analysisDays),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["retention-policy"] });
      toast("Retention policy saved");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const purge = useMutation({
    mutationFn: () => client.purgeRetention(),
    onSuccess: (result) => {
      toast(
        `Purged audit=${result.deleted_audit_events} reports=${result.deleted_reports} jobs=${result.deleted_jobs} runs=${result.deleted_analysis_runs}`,
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <section className="admin-block">
      <h2 className="display panel-title">
        Retention policy
      </h2>
      <p className="kicker">
        Routine audit/events age out by policy. Critical security actions and sensitive resource types
        are retained. Purge runs immediately for this organization.
      </p>
      {policy.isError && (
        <QueryError message={(policy.error as Error).message} onRetry={() => void policy.refetch()} />
      )}
      <div className="row row-loose">
        <label className="field">
          <span>Routine audit days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={auditDays}
            onChange={(e) => setAuditDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Reports days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={reportDays}
            onChange={(e) => setReportDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Jobs days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={jobDays}
            onChange={(e) => setJobDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Analysis runs days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={analysisDays}
            onChange={(e) => setAnalysisDays(e.target.value)}
          />
        </label>
      </div>
      <div className="row">
        <button className="btn btn-primary" type="button" disabled={save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? "Saving…" : "Save policy"}
        </button>
        <button
          className="btn btn-danger"
          type="button"
          disabled={purge.isPending}
          onClick={() => {
            if (!window.confirm("Permanently delete audit events, reports, jobs, and analysis runs past retention?")) {
              return;
            }
            purge.mutate();
          }}
        >
          {purge.isPending ? "Purging…" : "Run purge now"}
        </button>
      </div>
    </section>
  );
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
        <h2 className="display panel-title">
          Organization audit
        </h2>
        <p className="kicker">Requires `audit.read` to list organization-wide events.</p>
      </section>
    );
  }
  return (
    <section className="admin-block" id="organization-audit">
      <h2 className="display panel-title">
        Organization audit
      </h2>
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
