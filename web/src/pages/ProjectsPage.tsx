import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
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
            <p className="kicker">Each project holds one or more threat models. Open a model to draw architecture and run analysis.</p>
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
        {dashboard.data && (
          <dl className="ledger">
            <div>
              <dt>Projects</dt>
              <dd>{dashboard.data.projects}</dd>
            </div>
            <div>
              <dt>Models</dt>
              <dd>{dashboard.data.models}</dd>
            </div>
            <div>
              <dt>Open candidates</dt>
              <dd>{dashboard.data.open_candidates}</dd>
            </div>
            <div>
              <dt>Open risks</dt>
              <dd>{dashboard.data.open_risks}</dd>
            </div>
            <div>
              <dt>Open findings</dt>
              <dd>{dashboard.data.open_findings}</dd>
            </div>
            <div>
              <dt>Remediation</dt>
              <dd>{dashboard.data.open_remediation}</dd>
            </div>
          </dl>
        )}
        <input
          className="search"
          style={{ maxWidth: 320 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter projects"
          aria-label="Filter projects"
        />
        {projects.isError && (
          <QueryError message={(projects.error as Error).message} onRetry={() => void projects.refetch()} />
        )}
        {projects.isLoading && <div className="busy">Loading projects…</div>}
        {!projects.isLoading && !projects.isError && visible.length === 0 && (
          <div className="empty">No projects match. Create one to start a threat model.</div>
        )}
        <div className="project-list">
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
  const createModel = useMutation({
    mutationFn: () =>
      client.createModel(id, { name: `${String(project.name)} model`, environment: "production" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["models", id] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Threat model created");
    },
  });
  return (
    <article className="project-row">
      <div>
        <strong className="display" style={{ fontSize: 22 }}>
          {String(project.name)}
        </strong>
        <div className="kicker">{String(project.description ?? "No description")}</div>
      </div>
      <div>
        {(models.data ?? []).length === 0 && <div className="empty">No models yet. Create one to open the canvas.</div>}
        {(models.data ?? []).map((m) => (
          <Link className="model-link" key={String(m.id)} to={`/models/${String(m.id)}`}>
            <span>{String(m.name)}</span>
            <span className="chip">{prettyStatus(String(m.status))}</span>
          </Link>
        ))}
      </div>
      <button className="btn" onClick={() => createModel.mutate()} disabled={createModel.isPending}>
        New threat model
      </button>
    </article>
  );
}
