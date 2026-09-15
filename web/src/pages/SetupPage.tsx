import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { client, setToken } from "../api";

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
    <div className="center">
      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault();
          setup.mutate();
        }}
      >
        <div className="brand">Threat Modeling Platform</div>
        <div className="muted">Initial setup — create the first organization and owner.</div>
        <input value={form.organization_name} onChange={(e) => setForm({ ...form, organization_name: e.target.value })} placeholder="Organization" />
        <input value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} placeholder="Display name" />
        <input value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="Email" />
        <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="Password" />
        {error && <div className="error">{error}</div>}
        <button className="primary" type="submit">Create organization</button>
      </form>
    </div>
  );
}
