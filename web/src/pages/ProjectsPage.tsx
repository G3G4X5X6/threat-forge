import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import type { AuthUser } from "../api";
import { client, setToken } from "../api";

export default function ProjectsPage({ user }: { user: AuthUser }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const projects = useQuery({ queryKey: ["projects"], queryFn: client.projects });
  const [name, setName] = useState("Payment API");
  const create = useMutation({
    mutationFn: () => client.createProject({ name, description: "MVP project" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["projects"] }),
  });

  return (
    <div>
      <div className="topbar">
        <div className="brand">Threat Modeling Platform</div>
        <div className="muted grow">{user.display_name} · {user.role}</div>
        <button
          onClick={() => {
            setToken(null);
            void client.logout();
            nav("/login");
          }}
        >
          Sign out
        </button>
      </div>
      <div className="page">
        <div className="row">
          <h2 className="grow">Projects</h2>
          <input style={{ width: 240 }} value={name} onChange={(e) => setName(e.target.value)} />
          <button className="primary" onClick={() => create.mutate()}>New project</button>
        </div>
        <div className="grid">
          {(projects.data ?? []).map((p) => (
            <ProjectTile key={String(p.id)} project={p} />
          ))}
        </div>
      </div>
    </div>
  );
}

function ProjectTile({ project }: { project: Record<string, unknown> }) {
  const qc = useQueryClient();
  const id = String(project.id);
  const models = useQuery({ queryKey: ["models", id], queryFn: () => client.models(id) });
  const createModel = useMutation({
    mutationFn: () => client.createModel(id, { name: `${String(project.name)} model`, environment: "production" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["models", id] }),
  });
  return (
    <div className="tile">
      <strong>{String(project.name)}</strong>
      <div className="muted">{String(project.description ?? "")}</div>
      {(models.data ?? []).map((m) => (
        <div key={String(m.id)} className="row">
          <Link to={`/models/${String(m.id)}`}>{String(m.name)}</Link>
          <span className="badge">{String(m.status)}</span>
        </div>
      ))}
      <button onClick={() => createModel.mutate()}>New threat model</button>
    </div>
  );
}
