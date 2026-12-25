import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  client,
  subscribeCollabEvents,
  type AuthUser,
  type PresenceEvent,
} from "../../api";
import { useUi } from "../../store";

const HEARTBEAT_MS = 12_000;

/** Keys that are safe to refresh when another collaborator signals an edit. */
const MODEL_DATA_KEYS = [
  "model",
  "architecture",
  "threats",
  "scenarios",
  "risks",
  "controls",
  "candidates",
  "findings",
  "remediation",
  "activity",
  "comments",
  "attack-coverage",
  "attack-paths",
  "import-draft",
  "evidence",
  "requirements",
] as const;

/**
 * Keeps presence heartbeats alive while the model workspace is open, streams
 * roster updates over SSE, and refreshes model data when another user edits.
 * Architecture lock remains the write gate — this is presence, not CRDT co-editing.
 */
export function useCollabPresence(modelId: string, user: AuthUser) {
  const qc = useQueryClient();
  const selectedId = useUi((s) => s.selectedId);
  const [roster, setRoster] = useState<PresenceEvent[]>([]);
  const rosterRef = useRef<PresenceEvent[]>([]);

  const applyRoster = useCallback((next: PresenceEvent[]) => {
    rosterRef.current = next;
    setRoster(next);
  }, []);

  const upsert = useCallback(
    (event: PresenceEvent) => {
      const without = rosterRef.current.filter((row) => row.user_id !== event.user_id);
      if (event.action === "leave") {
        applyRoster(without);
        return;
      }
      applyRoster([...without, event]);
    },
    [applyRoster],
  );

  useEffect(() => {
    if (!modelId) return;
    let cancelled = false;
    const ac = new AbortController();

    void client.collabPresence(modelId).then(
      (rows) => {
        if (!cancelled) applyRoster(rows);
      },
      () => {
        /* presence is best-effort */
      },
    );

    const connect = async () => {
      while (!cancelled && !ac.signal.aborted) {
        try {
          await subscribeCollabEvents(
            modelId,
            (event) => {
              upsert(event);
              if (event.user_id !== user.id && event.action === "edit") {
                for (const key of MODEL_DATA_KEYS) {
                  void qc.invalidateQueries({ queryKey: [key, modelId] });
                }
              }
            },
            ac.signal,
          );
        } catch {
          if (cancelled || ac.signal.aborted) return;
          await new Promise((r) => setTimeout(r, 2000));
        }
      }
    };
    void connect();

    return () => {
      cancelled = true;
      ac.abort();
      void client
        .heartbeatPresence(modelId, {
          action: "leave",
          display_name: user.display_name,
        })
        .catch(() => undefined);
    };
  }, [modelId, user.id, user.display_name, qc, upsert, applyRoster]);

  useEffect(() => {
    if (!modelId) return;
    const beat = () => {
      void client
        .heartbeatPresence(modelId, {
          action: "view",
          selection: selectedId ?? undefined,
          display_name: user.display_name,
        })
        .then(upsert)
        .catch(() => undefined);
    };
    beat();
    const timer = window.setInterval(beat, HEARTBEAT_MS);
    return () => window.clearInterval(timer);
  }, [modelId, selectedId, user.display_name, upsert]);

  return roster;
}

export function CollaboratorsStrip({
  roster,
  selfId,
}: {
  roster: PresenceEvent[];
  selfId: string;
}) {
  if (roster.length === 0) {
    return (
      <p className="kicker" aria-live="polite">
        Collaboration presence: waiting for the first heartbeat. Presence updates over SSE; the
        architecture lock is still the write gate (not CRDT co-editing).
      </p>
    );
  }
  return (
    <div className="stack" aria-live="polite">
      <p className="kicker">
        In-product presence (heartbeat + live roster). Architecture lock remains the write gate —
        this is not CRDT co-editing. When another collaborator edits, open panels refresh.
      </p>
      <ul className="attack-path-list">
        {roster.map((row) => (
          <li key={row.user_id}>
            <strong>{row.display_name}</strong>
            <span className="kicker">
              {" "}
              · {row.action}
              {row.user_id === selfId ? " · you" : ""}
              {row.selection ? " · selection " + row.selection : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Tell collaborators to refresh after a local write that changed shared model data. */
export function signalCollabEdit(
  modelId: string,
  user: AuthUser,
  selection?: string | null,
): void {
  void client
    .heartbeatPresence(modelId, {
      action: "edit",
      selection: selection ?? undefined,
      display_name: user.display_name,
    })
    .catch(() => undefined);
}
