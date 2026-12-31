import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { formatDate, prettyStatus, statusChipClass } from "../lib/copy";
import { inboxWorkHint } from "../lib/inbox";
import { useUi } from "../store";

/**
 * Projects page lessons (kept in code as the layout contract):
 * - One composition: project section + nested model table (not a 3-column scramble).
 * - Match global style: page-head, display titles, .table, plate background — no sheet bands.
 * - Useful fields without density panic: status, kit, env, lock, updated.
 * - Separate projects with spacing only (no ink rules between sections); keep normal table row rules.
 * - Only the model name link navigates; rename/delete are on-demand with standard controls.
 */

const KIT_LABELS: Record<string, string> = {
  sdl: "SDL",
  "web-api": "Web/API",
  cloud: "Cloud",
  microservice: "Services",
};

function kitLabel(profile: unknown) {
  const key = String(profile ?? "").trim();
  if (!key) return "—";
  return KIT_LABELS[key] ?? prettyStatus(key);
}

export default function ProjectsPage({ user }: { user: AuthUser }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const projects = useQuery({ queryKey: ["projects"], queryFn: client.projects });
  const dashboard = useQuery({ queryKey: ["dashboard"], queryFn: client.dashboard });
  const [name, setName] = useState("");
  const [filter, setFilter] = useState("");
  const create = useMutation({
    mutationFn: () => client.createProject({ name, description: "Application threat model" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      setName("");
      toast("Project created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (projects.data ?? []).filter((p) => String(p.name).toLowerCase().includes(q));
  }, [filter, projects.data]);

  const workHint = useMemo(() => inboxWorkHint(dashboard.data), [dashboard.data]);

  return (
    <Shell user={user}>
      <div className="page projects-page">
        <div className="page-head">
          <div>
            <h1 className="display">Projects</h1>
            <p className="kicker">
              {workHint ? (
                workHint.href ? (
                  <Link to={workHint.href}>{workHint.text}</Link>
                ) : (
                  workHint.text
                )
              ) : (
                "Open a model to draw the architecture and run analysis."
              )}
            </p>
          </div>
          <div className="projects-toolbar">
            <input
              className="search"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter projects"
              aria-label="Filter projects"
            />
            <form
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                if (!name.trim()) return;
                create.mutate();
              }}
            >
              <input
                className="search"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="New project name"
                aria-label="New project name"
              />
              <button className="btn btn-primary" type="submit" disabled={create.isPending || !name.trim()}>
                {create.isPending ? "Creating…" : "Create project"}
              </button>
            </form>
          </div>
        </div>

        {projects.isError && (
          <QueryError message={(projects.error as Error).message} onRetry={() => void projects.refetch()} />
        )}
        {projects.isLoading && <div className="busy" role="status" aria-busy="true">Loading projects…</div>}

        <div className="project-list">
          {!projects.isLoading && !projects.isError && visible.length === 0 && (
            <div className="empty">
              {(projects.data ?? []).length === 0
                ? "No projects yet. Create one to start a threat model."
                : "No projects match that name."}
            </div>
          )}
          {visible.map((p) => (
            <ProjectSection key={String(p.id)} project={p} />
          ))}
        </div>
      </div>
    </Shell>
  );
}

function ProjectSection({ project }: { project: Record<string, unknown> }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const id = String(project.id);
  const models = useQuery({ queryKey: ["models", id], queryFn: () => client.models(id) });
  const [profile, setProfile] = useState("web-api");
  const [projectName, setProjectName] = useState(String(project.name ?? ""));
  const [editing, setEditing] = useState(false);
  const [showMembers, setShowMembers] = useState(false);
  useEffect(() => {
    setProjectName(String(project.name ?? ""));
  }, [project.name]);

  const renameProject = useMutation({
    mutationFn: () => client.patchProject(id, { name: projectName.trim() }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      setEditing(false);
      toast("Project renamed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const deleteProject = useMutation({
    mutationFn: () => client.deleteProject(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Project deleted");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const createModel = useMutation({
    mutationFn: () =>
      client.createModel(id, {
        name: `${projectName.trim() || String(project.name)} model`,
        environment: "production",
        profile,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["models", id] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Threat model created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const desc = String(project.description ?? "").trim();
  const showDesc = Boolean(desc && desc !== "No description" && desc !== "Application threat model");
  const modelCount = (models.data ?? []).length;

  return (
    <section className="project-section">
      <header className="project-section-head">
        <div className="project-section-identity">
          {editing ? (
            <form
              className="rename-row"
              onSubmit={(e) => {
                e.preventDefault();
                if (!projectName.trim() || renameProject.isPending) return;
                renameProject.mutate();
              }}
            >
              <input
                className="search"
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                aria-label="Project name"
                autoFocus
              />
              <button
                className="btn btn-primary"
                type="submit"
                disabled={!projectName.trim() || renameProject.isPending}
              >
                {renameProject.isPending ? "Saving…" : "Save"}
              </button>
              <button
                className="btn"
                type="button"
                disabled={renameProject.isPending}
                onClick={() => {
                  setProjectName(String(project.name ?? ""));
                  setEditing(false);
                }}
              >
                Cancel
              </button>
            </form>
          ) : (
            <>
              <h2 className="display project-title">{String(project.name)}</h2>
              <p className="kicker project-meta">
                <span className={statusChipClass(project.status ?? "active")}>{prettyStatus(String(project.status ?? "active"))}</span>
                <span>
                  {modelCount} model{modelCount === 1 ? "" : "s"}
                </span>
                <span>Updated {formatDate(project.updated_at)}</span>
                {showDesc ? <span>{desc}</span> : null}
              </p>
            </>
          )}
        </div>
        <div className="project-section-actions row">
          {!editing && (
            <>
              <button className="btn" type="button" onClick={() => setEditing(true)}>
                Rename
              </button>
              <button
                className="btn"
                type="button"
                aria-expanded={showMembers}
                aria-pressed={showMembers}
                onClick={() => setShowMembers((v) => !v)}
              >
                {showMembers ? "Hide members" : "Members"}
              </button>
              <button
                className="btn btn-danger"
                type="button"
                disabled={deleteProject.isPending}
                onClick={() => {
                  if (
                    !window.confirm(
                      `Delete project “${String(project.name)}” and all of its threat models?`,
                    )
                  ) {
                    return;
                  }
                  deleteProject.mutate();
                }}
              >
                {deleteProject.isPending ? "Deleting…" : "Delete"}
              </button>
            </>
          )}
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            aria-label="Modeling kit"
            disabled={createModel.isPending}
          >
            <option value="sdl">SDL</option>
            <option value="web-api">Web/API</option>
            <option value="cloud">Cloud</option>
            <option value="microservice">Services</option>
          </select>
          <button className="btn btn-primary" type="button" onClick={() => createModel.mutate()} disabled={createModel.isPending}>
            {createModel.isPending ? "Creating…" : "New threat model"}
          </button>
        </div>
      </header>

      {models.isError && (
        <QueryError message={(models.error as Error).message} onRetry={() => void models.refetch()} />
      )}
      {!models.isError && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Model</th>
                <th scope="col">Status</th>
                <th scope="col">Kit</th>
                <th scope="col">Environment</th>
                <th scope="col">Architecture</th>
                <th scope="col">Updated</th>
                <th scope="col" />
              </tr>
            </thead>
            <tbody>
              {models.isLoading && (
                <tr>
                  <td colSpan={7} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading threat models…</span>
                  </td>
                </tr>
              )}
              {!models.isLoading && modelCount === 0 && (
                <tr>
                  <td colSpan={7} className="empty-row">
                    No threat models yet. Create one to open the canvas.
                  </td>
                </tr>
              )}
              {(models.data ?? []).map((m) => (
                <ModelRow key={String(m.id)} projectId={id} model={m} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {showMembers ? <ProjectMembersPanel projectId={id} /> : null}
    </section>
  );
}

function ProjectMembersPanel({ projectId }: { projectId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [userId, setUserId] = useState("");
  const [roleId, setRoleId] = useState("role-member");
  const members = useQuery({
    queryKey: ["project-members", projectId],
    queryFn: () => client.projectMembers(projectId),
  });
  const users = useQuery({ queryKey: ["users"], queryFn: client.users });
  const roles = useQuery({ queryKey: ["roles"], queryFn: client.roles });
  const grant = useMutation({
    mutationFn: () => client.addProjectMember(projectId, { user_id: userId, role_id: roleId }),
    onSuccess: () => {
      setUserId("");
      void qc.invalidateQueries({ queryKey: ["project-members", projectId] });
      toast("Project role granted");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => client.removeProjectMember(projectId, id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["project-members", projectId] });
      toast("Project role revoked");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const memberIds = new Set((members.data ?? []).map((m) => String(m.user_id)));
  const candidates = (users.data ?? []).filter((u) => !memberIds.has(String(u.id)));

  return (
    <div className="project-members">
      <h3 className="display subpanel-title">Project role override</h3>
      <p className="kicker">
        Grant a project role to users whose organization role is too narrow. Membership permissions
        apply only inside this project.
      </p>
      <div className="row toolbar">
        <select
          value={userId}
          onChange={(e) => setUserId(e.target.value)}
          aria-label="User to grant"
        >
          <option value="">Select user…</option>
          {candidates.map((u) => (
            <option key={String(u.id)} value={String(u.id)}>
              {String(u.display_name)} ({String(u.email)})
            </option>
          ))}
        </select>
        <select value={roleId} onChange={(e) => setRoleId(e.target.value)} aria-label="Project role">
          {(roles.data ?? [])
            .filter((r) => ["viewer", "member", "security_engineer", "admin"].includes(String(r.name)))
            .map((r) => (
              <option key={String(r.id)} value={String(r.id)}>
                {String(r.name)}
              </option>
            ))}
        </select>
        <button
          className="btn btn-primary"
          type="button"
          disabled={!userId || grant.isPending}
          onClick={() => grant.mutate()}
        >
          {grant.isPending ? "Granting…" : "Grant role"}
        </button>
      </div>
      {members.isError && (
        <QueryError message={(members.error as Error).message} onRetry={() => void members.refetch()} />
      )}
      {!members.isError && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">User</th>
                <th scope="col">Email</th>
                <th scope="col">Project role</th>
                <th scope="col" />
              </tr>
            </thead>
            <tbody>
              {members.isLoading && (
                <tr>
                  <td colSpan={4} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading project overrides…</span>
                  </td>
                </tr>
              )}
              {!members.isLoading && (members.data ?? []).length === 0 && (
                <tr>
                  <td colSpan={4} className="empty-row">
                    No project-level overrides yet.
                  </td>
                </tr>
              )}
              {(members.data ?? []).map((m) => (
                  <tr key={String(m.user_id)}>
                    <td data-label="User">{String(m.display_name)}</td>
                    <td data-label="Email">{String(m.email)}</td>
                    <td data-label="Project role">
                      <span className={statusChipClass(m.role_name)}>{prettyStatus(String(m.role_name))}</span>
                    </td>
                    <td>
                      <button
                        className="btn btn-danger"
                        type="button"
                        disabled={revoke.isPending}
                        onClick={() => revoke.mutate(String(m.user_id))}
                      >
                        {revoke.isPending ? "Revoking…" : "Revoke"}
                      </button>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ModelMembersPanel({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [userId, setUserId] = useState("");
  const [roleId, setRoleId] = useState("role-viewer");
  const members = useQuery({
    queryKey: ["model-members", modelId],
    queryFn: () => client.modelMembers(modelId),
  });
  const users = useQuery({ queryKey: ["users"], queryFn: client.users });
  const roles = useQuery({ queryKey: ["roles"], queryFn: client.roles });
  const grant = useMutation({
    mutationFn: () => client.addModelMember(modelId, { user_id: userId, role_id: roleId }),
    onSuccess: () => {
      setUserId("");
      void qc.invalidateQueries({ queryKey: ["model-members", modelId] });
      toast("Model role granted");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => client.removeModelMember(modelId, id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model-members", modelId] });
      toast("Model role revoked");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const memberIds = new Set((members.data ?? []).map((m) => String(m.user_id)));
  const candidates = (users.data ?? []).filter((u) => !memberIds.has(String(u.id)));
  return (
    <div className="project-members">
      <h3 className="display subpanel-title">Model role</h3>
      <p className="kicker">
        Grant a role that applies only to this threat model. It does not open the rest of the project.
      </p>
      <div className="row toolbar">
        <select value={userId} onChange={(e) => setUserId(e.target.value)} aria-label="Model member">
          <option value="">Select user…</option>
          {candidates.map((u) => (
            <option key={String(u.id)} value={String(u.id)}>
              {String(u.display_name)} ({String(u.email)})
            </option>
          ))}
        </select>
        <select value={roleId} onChange={(e) => setRoleId(e.target.value)} aria-label="Model role">
          {(roles.data ?? [])
            .filter((r) => ["viewer", "member", "security_engineer", "admin"].includes(String(r.name)))
            .map((r) => (
              <option key={String(r.id)} value={String(r.id)}>
                {String(r.name)}
              </option>
            ))}
        </select>
        <button className="btn btn-primary" type="button" disabled={!userId || grant.isPending} onClick={() => grant.mutate()}>
          {grant.isPending ? "Granting…" : "Grant model role"}
        </button>
      </div>
      {members.isError && (
        <QueryError message={(members.error as Error).message} onRetry={() => void members.refetch()} />
      )}
      {users.isError && (
        <QueryError message={(users.error as Error).message} onRetry={() => void users.refetch()} />
      )}
      {roles.isError && (
        <QueryError message={(roles.error as Error).message} onRetry={() => void roles.refetch()} />
      )}
      {!members.isError && (
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">User</th>
            <th scope="col">Email</th>
            <th scope="col">Model role</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {members.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading model access…</span>
              </td>
            </tr>
          )}
          {!members.isLoading && (members.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No model-level overrides yet.</td>
            </tr>
          )}
          {(members.data ?? []).map((m) => (
            <tr key={String(m.user_id)}>
              <td data-label="User">{String(m.display_name)}</td>
              <td data-label="Email">{String(m.email)}</td>
              <td data-label="Model role">
                <span className={statusChipClass(m.role_name)}>{prettyStatus(String(m.role_name))}</span>
              </td>
              <td className="table-actions">
                <button className="btn btn-danger" type="button" disabled={revoke.isPending} onClick={() => revoke.mutate(String(m.user_id))}>
                  {revoke.isPending ? "Revoking…" : "Revoke model role"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      )}
    </div>
  );
}

function ModelRow({ projectId, model }: { projectId: string; model: Record<string, unknown> }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const modelId = String(model.id);
  const [name, setName] = useState(String(model.name ?? ""));
  const [editing, setEditing] = useState(false);
  const [showAccess, setShowAccess] = useState(false);
  useEffect(() => {
    setName(String(model.name ?? ""));
  }, [model.name]);

  const rename = useMutation({
    mutationFn: () => client.patchModel(modelId, { name: name.trim() }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["models", projectId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      setEditing(false);
      toast("Threat model renamed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: () => client.deleteModel(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["models", projectId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Threat model deleted");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  if (editing) {
    return (
      <tr>
        <td colSpan={7}>
          <form
            className="rename-row"
            onSubmit={(e) => {
              e.preventDefault();
              if (!name.trim() || rename.isPending) return;
              rename.mutate();
            }}
          >
            <input
              className="search"
              value={name}
              onChange={(e) => setName(e.target.value)}
              aria-label="Threat model name"
              autoFocus
            />
            <button className="btn btn-primary" type="submit" disabled={!name.trim() || rename.isPending}>
              {rename.isPending ? "Saving…" : "Save"}
            </button>
            <button
              className="btn"
              type="button"
              disabled={rename.isPending}
              onClick={() => {
                setName(String(model.name ?? ""));
                setEditing(false);
              }}
            >
              Cancel
            </button>
          </form>
        </td>
      </tr>
    );
  }

  const locked = Boolean(model.architecture_locked);
  return (
    <>
    <tr>
      <td data-label="Model">
        <Link className="model-name-link" to={`/models/${modelId}`}>
          {String(model.name)}
        </Link>
      </td>
      <td data-label="Status">
        <span className={statusChipClass(model.status)}>{prettyStatus(String(model.status))}</span>
      </td>
      <td data-label="Kit">{kitLabel(model.profile)}</td>
      <td data-label="Environment">{prettyStatus(String(model.environment ?? "—"))}</td>
      <td data-label="Architecture">{locked ? <span className="chip">locked</span> : <span className="muted">open</span>}</td>
      <td className="mono" data-label="Updated">{formatDate(model.updated_at)}</td>
      <td>
        <div className="row table-actions">
          <button className="btn" type="button" onClick={() => setEditing(true)}>
            Rename
          </button>
          <button
            className="btn"
            type="button"
            aria-expanded={showAccess}
            aria-pressed={showAccess}
            onClick={() => setShowAccess((open) => !open)}
          >
            Model access
          </button>
          <button
            className="btn btn-danger"
            type="button"
            disabled={remove.isPending}
            onClick={() => {
              if (!window.confirm(`Delete threat model “${String(model.name)}”?`)) return;
              remove.mutate();
            }}
          >
            {remove.isPending ? "Deleting…" : "Delete"}
          </button>
        </div>
      </td>
    </tr>
    {showAccess ? (
      <tr>
        <td colSpan={7}>
          <ModelMembersPanel modelId={modelId} />
        </td>
      </tr>
    ) : null}
    </>
  );
}
