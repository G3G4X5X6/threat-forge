import * as Dialog from "@radix-ui/react-dialog";
import * as VisuallyHidden from "@radix-ui/react-visually-hidden";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { client } from "../api";
import { useUi, type WorkspaceTab } from "../store";

const VIEWS: WorkspaceTab[] = [
  "canvas",
  "candidates",
  "threats",
  "scenarios",
  "risks",
  "controls",
  "requirements",
  "findings",
  "remediation",
  "runs",
  "revisions",
  "libraries",
  "reports",
  "attack",
  "agent",
  "activity",
  "audit",
];

type Command = {
  id: string;
  label: string;
  hint?: string;
  run: () => void;
};

export default function CommandPalette() {
  const open = useUi((s) => s.commandOpen);
  const setOpen = useUi((s) => s.setCommandOpen);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const extra = useUi((s) => s.extraCommands);
  const sheet = useUi((s) => s.sheetCommands);
  const nav = useNavigate();
  const { modelId } = useParams();
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(!open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, setOpen]);

  useEffect(() => {
    if (open) {
      setQ("");
      setActive(0);
    }
  }, [open]);

  const search = useQuery({
    queryKey: ["search", q.trim()],
    queryFn: () => client.search(q.trim()),
    enabled: open && q.trim().length >= 2,
  });

  const commands = useMemo(() => {
    const base: Command[] = [
      { id: "projects", label: "Go to projects", run: () => nav("/projects") },
      { id: "findings", label: "Go to findings center", run: () => nav("/findings") },
      { id: "admin", label: "Go to administration", run: () => nav("/admin") },
      ...VIEWS.map((tab) => ({
        id: `view-${tab}`,
        label: `Open ${tab}`,
        hint: modelId ? "this model" : "needs a model",
        run: () => {
          if (modelId) setTab(tab);
          else nav("/projects");
        },
      })),
      ...extra,
      ...sheet,
    ];
    const query = q.trim().toLowerCase();
    const local = query ? base.filter((c) => c.label.toLowerCase().includes(query)) : base;
    const remote: Command[] = (search.data?.hits ?? []).map((hit) => {
      const kind = String(hit.kind ?? "result");
      const id = String(hit.id ?? "");
      const title = String(hit.title ?? id);
      const href = String(hit.href ?? "/projects");
      const hitModelId = hit.model_id ? String(hit.model_id) : "";
      return {
        id: `hit-${kind}-${id}`,
        label: title,
        hint: [kind, hit.subtitle ? String(hit.subtitle) : ""].filter(Boolean).join(" · "),
        run: () => {
          if (
            (kind === "threat" ||
              kind === "finding" ||
              kind === "risk" ||
              kind === "control" ||
              kind === "requirement" ||
              kind === "candidate" ||
              kind === "scenario" ||
              kind === "remediation" ||
              kind === "asset" ||
              kind === "data" ||
              kind === "evidence" ||
              kind === "comment" ||
              kind === "reference" ||
              kind === "exception") &&
            hitModelId
          ) {
            setSelectedId(id);
            nav(href);
            return;
          }
          nav(href);
        },
      };
    });
    return [...remote, ...local];
  }, [extra, modelId, nav, q, search.data, setSelectedId, setTab, sheet]);

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Overlay className="command-overlay" />
        <Dialog.Content className="command-panel" aria-describedby={undefined}>
          <VisuallyHidden.Root>
            <Dialog.Title>Command palette</Dialog.Title>
          </VisuallyHidden.Root>
          <input
            autoFocus
            placeholder="Search models, threats, findings, or jump to a view"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((i) => Math.min(i + 1, Math.max(commands.length - 1, 0)));
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((i) => Math.max(i - 1, 0));
              }
              if (e.key === "Enter") {
                commands[active]?.run();
                setOpen(false);
              }
            }}
          />
          {commands.length === 0 && (
            <div className="empty palette-empty">
              {q.trim().length >= 2 && search.isFetching
                ? "Searching…"
                : "No matching commands or records."}
            </div>
          )}
          {commands.map((c, i) => (
            <button
              key={c.id}
              type="button"
              data-active={i === active}
              onMouseEnter={() => setActive(i)}
              onClick={() => {
                c.run();
                setOpen(false);
              }}
            >
              {c.label}
              {c.hint && <span className="kicker"> {c.hint}</span>}
            </button>
          ))}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
