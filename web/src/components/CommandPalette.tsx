import * as Dialog from "@radix-ui/react-dialog";
import * as VisuallyHidden from "@radix-ui/react-visually-hidden";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useUi, type WorkspaceTab } from "../store";

const VIEWS: WorkspaceTab[] = [
  "canvas",
  "candidates",
  "threats",
  "scenarios",
  "risks",
  "controls",
  "findings",
  "remediation",
  "runs",
  "revisions",
  "libraries",
  "reports",
  "audit",
];

export default function CommandPalette() {
  const open = useUi((s) => s.commandOpen);
  const setOpen = useUi((s) => s.setCommandOpen);
  const setTab = useUi((s) => s.setTab);
  const extra = useUi((s) => s.extraCommands);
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

  const commands = useMemo(() => {
    const base = [
      { id: "projects", label: "Go to projects", run: () => nav("/projects") },
      { id: "admin", label: "Go to administration", run: () => nav("/admin") },
      ...VIEWS.map((tab) => ({
        id: tab,
        label: `Open ${tab}`,
        hint: modelId ? "this model" : "needs a model",
        run: () => {
          if (modelId) setTab(tab);
          else nav("/projects");
        },
      })),
      ...extra,
    ];
    const query = q.trim().toLowerCase();
    return query ? base.filter((c) => c.label.toLowerCase().includes(query)) : base;
  }, [extra, modelId, nav, q, setTab]);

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
            placeholder="Jump to a view or action"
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
          {commands.length === 0 && <div className="empty" style={{ padding: 14 }}>No matching commands.</div>}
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
