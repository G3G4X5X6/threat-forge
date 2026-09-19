import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { client, isMfaRequired, setToken } from "../api";
import DiagramMark from "../components/DiagramMark";

type Mode = "sign-in" | "mfa" | "reset-request" | "reset-confirm";

export default function LoginPage() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [mode, setMode] = useState<Mode>("sign-in");
  const [email, setEmail] = useState("owner@example.com");
  const [password, setPassword] = useState("password123");
  const [challenge, setChallenge] = useState("");
  const [code, setCode] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const enter = async (value: string) => {
    setToken(value);
    await qc.invalidateQueries();
    nav("/projects");
  };

  const login = useMutation({
    mutationFn: () => client.login({ email, password }),
    onSuccess: async (data) => {
      // A confirmed second factor answers with a challenge instead of a session.
      if (isMfaRequired(data)) {
        setError(null);
        setCode("");
        setChallenge(data.challenge);
        setMode("mfa");
        return;
      }
      await enter(data.token);
    },
    onError: (err: Error) => setError(err.message),
  });

  const verifyMfa = useMutation({
    mutationFn: () => client.verifyMfa({ challenge, code }),
    onSuccess: async (data) => enter(data.token),
    onError: (err: Error) => setError(err.message),
  });

  const requestReset = useMutation({
    mutationFn: () => client.requestPasswordReset(email),
    onSuccess: (data) => {
      setError(null);
      if (data.token) {
        setResetToken(data.token);
        setMode("reset-confirm");
        setMessage("Reset token issued for local delivery. Set a new password below.");
      } else {
        setMessage("If that account exists, a reset was issued.");
      }
    },
    onError: (err: Error) => setError(err.message),
  });

  const confirmReset = useMutation({
    mutationFn: () =>
      client.confirmPasswordReset({ token: resetToken, new_password: newPassword }),
    onSuccess: () => {
      setError(null);
      setMessage("Password updated. Sign in with the new password.");
      setPassword(newPassword);
      setMode("sign-in");
    },
    onError: (err: Error) => setError(err.message),
  });

  return (
    <div className="auth-split">
      <section className="auth-art">
        <div>
          <h1 className="display">Model the system. Review what the rules found.</h1>
          <p>
            Architecture stays canonical. The canvas is only a projection. Every candidate keeps its
            evidence.
          </p>
          <DiagramMark />
        </div>
        <p>Rules propose. You decide.</p>
      </section>
      <div className="auth-form">
        {mode === "sign-in" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setMessage(null);
              login.mutate();
            }}
          >
            <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
              Sign in
            </h2>
            <label className="field">
              <span>Email</span>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </label>
            <label className="field">
              <span>Password</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
            {message && <div className="kicker">{message}</div>}
            {error && <div className="error">{error}</div>}
            <button className="btn btn-primary" type="submit" disabled={login.isPending}>
              {login.isPending ? "Signing in…" : "Sign in"}
            </button>
            <button
              className="btn"
              type="button"
              onClick={() => {
                setError(null);
                setMessage(null);
                setMode("reset-request");
              }}
            >
              Forgot password
            </button>
          </form>
        )}

        {mode === "mfa" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setMessage(null);
              verifyMfa.mutate();
            }}
          >
            <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
              Two-factor code
            </h2>
            <p className="kicker">
              Enter the 6-digit code from your authenticator app, or one of your unused recovery
              codes.
            </p>
            <label className="field">
              <span>Code</span>
              <input
                value={code}
                onChange={(e) => setCode(e.target.value)}
                required
                autoFocus
                autoComplete="one-time-code"
                className="mono"
              />
            </label>
            {message && <div className="kicker">{message}</div>}
            {error && <div className="error">{error}</div>}
            <button className="btn btn-primary" type="submit" disabled={verifyMfa.isPending}>
              {verifyMfa.isPending ? "Verifying…" : "Verify"}
            </button>
            <button
              className="btn"
              type="button"
              onClick={() => {
                setError(null);
                setCode("");
                setChallenge("");
                setMode("sign-in");
              }}
            >
              Back to sign in
            </button>
          </form>
        )}

        {mode === "reset-request" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              requestReset.mutate();
            }}
          >
            <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
              Reset password
            </h2>
            <p className="kicker">
              v1 returns a one-time token locally (no SMTP). Tokens are stored only as hashes.
            </p>
            <label className="field">
              <span>Email</span>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </label>
            {message && <div className="kicker">{message}</div>}
            {error && <div className="error">{error}</div>}
            <button className="btn btn-primary" type="submit" disabled={requestReset.isPending}>
              {requestReset.isPending ? "Requesting…" : "Request reset"}
            </button>
            <button
              className="btn"
              type="button"
              onClick={() => {
                setError(null);
                setMessage(null);
                setMode("sign-in");
              }}
            >
              Back to sign in
            </button>
          </form>
        )}

        {mode === "reset-confirm" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              confirmReset.mutate();
            }}
          >
            <h2 className="display" style={{ margin: 0, fontSize: 28 }}>
              Choose new password
            </h2>
            <label className="field">
              <span>Reset token</span>
              <input
                value={resetToken}
                onChange={(e) => setResetToken(e.target.value)}
                required
                className="mono"
              />
            </label>
            <label className="field">
              <span>New password</span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                minLength={8}
              />
            </label>
            {message && <div className="kicker">{message}</div>}
            {error && <div className="error">{error}</div>}
            <button className="btn btn-primary" type="submit" disabled={confirmReset.isPending}>
              {confirmReset.isPending ? "Updating…" : "Update password"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
