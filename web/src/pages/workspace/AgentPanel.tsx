import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { client, type AgentMessage, type AgentSession } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

/**
 * Local advisory AI Agent surface. Sessions call deterministic tools only.
 * Replies never invent Evidence and never accept threat candidates.
 */
export default function AgentPanel({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [codeBlob, setCodeBlob] = useState("");

  const sessions = useQuery({
    queryKey: ["agent-sessions", modelId],
    queryFn: () => client.listAgentSessions(modelId),
  });

  useEffect(() => {
    if (sessionId) return;
    const first = sessions.data?.[0];
    if (first) setSessionId(first.id);
  }, [sessions.data, sessionId]);

  const messages = useQuery({
    queryKey: ["agent-messages", modelId, sessionId],
    queryFn: () => client.listAgentMessages(modelId, sessionId!),
    enabled: Boolean(sessionId),
  });

  const createSession = useMutation({
    mutationFn: () => client.createAgentSession(modelId, { title: "Advisory session" }),
    onSuccess: (row) => {
      setSessionId(row.id);
      void qc.invalidateQueries({ queryKey: ["agent-sessions", modelId] });
      toast("Agent session started");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const send = useMutation({
    mutationFn: () =>
      client.agentMessage(modelId, sessionId!, {
        content: draft.trim(),
        code_blob: codeBlob.trim() || undefined,
      }),
    onSuccess: () => {
      setDraft("");
      void qc.invalidateQueries({ queryKey: ["agent-messages", modelId, sessionId] });
      void qc.invalidateQueries({ queryKey: ["agent-sessions", modelId] });
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const active: AgentSession | undefined = useMemo(
    () => (sessions.data ?? []).find((row) => row.id === sessionId),
    [sessions.data, sessionId],
  );

  return (
    <div className="page">
      <h2 className="display panel-title">AI Agent</h2>
      <p className="kicker">
        Advisory only. The agent can validate, summarize analysis, reason attack paths, preview
        code-assist drafts, and report coverage. It does not invent Evidence or accept candidates —
        a human still reviews every threat.
      </p>

      <div className="row toolbar">
        <button
          className="btn btn-primary"
          type="button"
          disabled={createSession.isPending}
          onClick={() => createSession.mutate()}
        >
          {createSession.isPending ? "Starting…" : "New session"}
        </button>
        <label className="field field-md">
          <span>Session</span>
          <select
            aria-label="Agent session"
            value={sessionId ?? ""}
            onChange={(e) => setSessionId(e.target.value || null)}
          >
            <option value="">Select session…</option>
            {(sessions.data ?? []).map((row) => (
              <option key={row.id} value={row.id}>
                {(row.title || "Session").slice(0, 48)} · {row.mode} · {row.updated_at}
              </option>
            ))}
          </select>
        </label>
        {active ? <span className="chip">{active.mode}</span> : null}
      </div>

      {sessions.isError && (
        <QueryError
          message={(sessions.error as Error).message}
          onRetry={() => void sessions.refetch()}
        />
      )}

      {!sessionId && !sessions.isLoading && (
        <div className="empty">Start a session to ask advisory questions about this model.</div>
      )}

      {sessionId ? (
        <>
          <div className="stack-md section-block agent-thread" aria-live="polite">
            {messages.isLoading && (
              <div className="busy" role="status" aria-busy="true">
                Loading messages…
              </div>
            )}
            {messages.isError && (
              <QueryError
                message={(messages.error as Error).message}
                onRetry={() => void messages.refetch()}
              />
            )}
            {(messages.data ?? []).map((msg) => (
              <AgentTurn key={msg.id} message={msg} />
            ))}
            {!messages.isLoading && (messages.data ?? []).length === 0 && (
              <div className="empty">No messages yet. Ask for a validation summary or attack paths.</div>
            )}
          </div>

          <form
            className="stack form-narrow"
            onSubmit={(e) => {
              e.preventDefault();
              if (!draft.trim() || !sessionId) return;
              send.mutate();
            }}
          >
            <label className="field">
              <span>Message</span>
              <textarea
                rows={3}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="e.g. Summarize attack paths and coverage gaps"
                required
              />
            </label>
            <label className="field">
              <span>Optional code blob (OpenAPI / Dockerfile / Kubernetes)</span>
              <textarea
                rows={4}
                className="mono"
                value={codeBlob}
                onChange={(e) => setCodeBlob(e.target.value)}
                placeholder="Paste a document for a draft preview — commit still requires human review"
              />
            </label>
            <button
              className="btn btn-primary"
              type="submit"
              disabled={send.isPending || !draft.trim()}
            >
              {send.isPending ? "Sending…" : "Send"}
            </button>
          </form>
        </>
      ) : null}
    </div>
  );
}

function AgentTurn({ message }: { message: AgentMessage }) {
  const tools = message.tool_results;
  return (
    <article className="admin-block note">
      <div className="row row-between">
        <span className="chip">{message.role}</span>
        <span className="kicker">{message.created_at}</span>
      </div>
      <p className="wrap-anywhere note-body">{message.content}</p>
      {tools != null ? (
        <pre className="mono wrap-anywhere" style={{ fontSize: "0.85em", overflow: "auto" }}>
          {typeof tools === "string" ? tools : JSON.stringify(tools, null, 2)}
        </pre>
      ) : null}
    </article>
  );
}
