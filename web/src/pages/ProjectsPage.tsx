import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { AuthUser } from "../api";
import { client } from "../api";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { prettyStatus } from "../lib/copy";
import { useUi } from "../store";

export default function ProjectsPage({ user }: { user: AuthUser }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const projects = useQuery({ queryKey: ["projects"], queryFn: client.projects });
  const dashboard = useQuery({ queryKey: ["dashboard"], queryFn: client.dashboard });
  const [name, setName] = useState("Payment API");
  const [filter, setFilter] = useState("");
  const create = useMutation({
    mutationFn: () => client.createProject({ name, description: "Application threat model" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Project created");
    },
  });
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (projects.data ?? []).filter((p) => String(p.name).toLowerCase().includes(q));
  }, [filter, projects.data]);

  return (
    <Shell user={user}>
      <div className="page">
        <div className="page-head">
          <div>
            <h1 className="display">Projects</h1>
            <p className="kicker">Open a model to draw the architecture and run analysis.</p>
          </div>
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              create.mutate();
            }}
          >
            <input
              className="search"
              style={{ width: 220 }}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Project name"
              aria-label="New project name"
            />
            <button className="btn btn-primary" type="submit" disabled={create.isPending}>
              Create project
            </button>
          </form>
        </div>
        {dashboard.data &&
          (dashboard.data.open_candidates > 0 ||
            dashboard.data.open_risks > 0 ||
            dashboard.data.open_findings > 0 ||
            dashboard.data.open_remediation > 0) && (
            <p className="work-call">
              {dashboard.data.open_candidates > 0 ? (
                <>
                  <b>{dashboard.data.open_candidates}</b> candidates still need a human decision.
                </>
              ) : dashboard.data.open_findings > 0 ? (
                <>
                  <b>{dashboard.data.open_findings}</b> findings are still open.
                </>
              ) : dashboard.data.open_risks > 0 ? (
                <>
                  <b>{dashboard.data.open_risks}</b> open risks remain untreated.
                </>
              ) : (
                <>
                  <b>{dashboard.data.open_remediation}</b> remediation tasks are still open.
                </>
              )}
            </p>
          )}
        {projects.isError && (
          <QueryError message={(projects.error as Error).message} onRetry={() => void projects.refetch()} />
        )}
        {projects.isLoading && <div className="busy">Loading projects…</div>}
        <div className="project-list">
          <div className="list-toolbar">
            <input
              className="search"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter projects"
              aria-label="Filter projects"
            />
          </div>
          {!projects.isLoading && !projects.isError && visible.length === 0 && (
            <div className="empty">
              {(projects.data ?? []).length === 0
                ? "No projects yet. Create one to start a threat model."
                : "No projects match that name."}
            </div>
          )}
          {visible.map((p) => (
            <ProjectRow key={String(p.id)} project={p} />
          ))}
        </div>
      </div>
    </Shell>
  );
}

function ProjectRow({ project }: { project: Record<string, unknown> }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const id = String(project.id);
  const models = useQuery({ queryKey: ["models", id], queryFn: () => client.models(id) });
  const [profile, setProfile] = useState("web-api");
  const [projectName, setProjectName] = useState(String(project.name ?? ""));
  useEffect(() => {
    setProjectName(String(project.name ?? ""));
  }, [project.name]);
  const renameProject = useMutation({
    mutationFn: () => client.patchProject(id, { name: projectName.trim() }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      toast("Project renamed");
    },
    onError: (err: Error) => toast(err.message),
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
  });
  const dirty = projectName.trim() !== String(project.name ?? "").trim();
  return (
    <article className="project-row">
      <div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <input
            className="search"
            style={{ maxWidth: 280, fontFamily: "var(--font-display)", fontSize: 20 }}
            value={projectName}
            onChange={(e) => setProjectName(e.target.value)}
            aria-label="Project name"
          />
          <button
            className="btn"
            type="button"
            disabled={!dirty || !projectName.trim() || renameProject.isPending}
            onClick={() => renameProject.mutate()}
          >
            Save name
          </button>
        </div>
        <div className="kicker">{String(project.description ?? "No description")}</div>
      </div>
      <div>
        {(models.data ?? []).length === 0 && <div className="empty">No models yet. Create one to open the canvas.</div>}
        {(models.data ?? []).map((m) => (
          <ModelLink key={String(m.id)} projectId={id} model={m} />
        ))}
      </div>
      <div className="row">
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
        <button className="btn" onClick={() => createModel.mutate()} disabled={createModel.isPending}>
          New threat model
        </button>
      </div>
    </article>
  );
}

function ModelLink({ projectId, model }: { projectId: string; model: Record<string, unknown> }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const modelId = String(model.id);
  const [name, setName] = useState(String(model.name ?? ""));
  const [editing, setEditing] = useState(false);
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
    onError: (err: Error) => toast(err.message),
  });
  if (editing) {
    return (
      <div className="model-link" style={{ gap: 8 }}>
        <input
          className="search"
          style={{ flex: 1, maxWidth: 280 }}
          value={name}
          onChange={(e) => setName(e.target.value)}
          aria-label="Threat model name"
          autoFocus
        />
        <button
          className="btn btn-primary"
          type="button"
          disabled={!name.trim() || rename.isPending}
          onClick={() => rename.mutate()}
        >
          Save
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
      </div>
    );
  }
  return (
    <div className="model-link">
      <Link to={`/models/${modelId}`}>{String(model.name)}</Link>
      <span className="chip">{prettyStatus(String(model.status))}</span>
      <button className="btn" type="button" onClick={() => setEditing(true)}>
        Rename
      </button>
    </div>
  );
}
