import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { client, setToken } from "../api";
import DiagramMark from "../components/DiagramMark";

export default function LoginPage() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [email, setEmail] = useState("owner@example.com");
  const [password, setPassword] = useState("password123");
  const [error, setError] = useState<string | null>(null);
  const login = useMutation({
    mutationFn: () => client.login({ email, password }),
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
          <h1 className="display">Model the system. Review what the rules found.</h1>
          <p>Architecture stays canonical. The canvas is only a projection. Every candidate keeps its evidence.</p>
          <DiagramMark />
        </div>
        <p>Threat Forge — security engineering IDE</p>
      </section>
      <div className="auth-form">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            login.mutate();
          }}
        >
          <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
            Sign in
          </h2>
          <label className="field">
            <span>Email</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          </label>
          <label className="field">
            <span>Password</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
          {error && <div className="error">{error}</div>}
          <button className="btn btn-primary" type="submit" disabled={login.isPending}>
            {login.isPending ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
