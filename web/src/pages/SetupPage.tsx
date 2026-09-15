import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { client, setToken } from "../api";
import DiagramMark from "../components/DiagramMark";

export default function SetupPage() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [form, setForm] = useState({
    organization_name: "Acme Security",
    email: "owner@example.com",
    password: "password123",
    display_name: "Owner",
  });
  const [error, setError] = useState<string | null>(null);
  const setup = useMutation({
    mutationFn: () => client.setup(form),
    onSuccess: async (data) => {
      setToken(data.token);
      await qc.invalidateQueries();
      nav("/projects");
    },
    onError: (err: Error) => setError(err.message),
  });
  return (
    <div className="auth-split">
      <section className="auth-art">
        <div>
          <h1 className="display">Create the first model workspace.</h1>
          <p>This instance is empty. Name the organization and an owner; analysis stays local to that tenant.</p>
          <DiagramMark />
        </div>
        <p>Rules generate candidates. People accept threats.</p>
      </section>
      <div className="auth-form">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setup.mutate();
          }}
        >
          <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
            First-run setup
          </h2>
          <label className="field">
            <span>Organization</span>
            <input
              value={form.organization_name}
              onChange={(e) => setForm({ ...form, organization_name: e.target.value })}
              required
            />
          </label>
          <label className="field">
            <span>Your name</span>
            <input
              value={form.display_name}
              onChange={(e) => setForm({ ...form, display_name: e.target.value })}
              required
            />
          </label>
          <label className="field">
            <span>Email</span>
            <input
              type="email"
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              required
            />
          </label>
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              minLength={8}
              required
            />
          </label>
          {error && <div className="error">{error}</div>}
          <button className="btn btn-primary" type="submit" disabled={setup.isPending}>
            {setup.isPending ? "Creating…" : "Create organization"}
          </button>
        </form>
      </div>
    </div>
  );
}
