import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { client, setToken } from "../api";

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
    <div className="center">
      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault();
          login.mutate();
        }}
      >
        <div className="brand">Sign in</div>
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" />
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password" />
        {error && <div className="error">{error}</div>}
        <button className="primary" type="submit">Login</button>
      </form>
    </div>
  );
}
