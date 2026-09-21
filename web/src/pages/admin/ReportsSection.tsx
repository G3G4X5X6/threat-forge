import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useRecordSnapshot } from "../../lib/record-snapshot";
import { useUi } from "../../store";

export default function ReportsSection() {
  return <ReportTemplatesPanel />;
}

function ReportTemplatesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const templates = useQuery({
    queryKey: ["report-templates"],
    queryFn: client.reportTemplates,
  });
  const [kind, setKind] = useState("technical");
  const [format, setFormat] = useState("markdown");
  const selected =
    (templates.data ?? []).find(
      (row) => String(row.kind) === kind && String(row.format) === format,
    ) ?? null;
  const [name, setName] = useState("");
  const [body, setBody] = useState("");
  // Keyed on the template identity, not the row object: a refetch returns a new object for the
  // same template and must not reset an editor with unsaved text in it.
  const editing = useRecordSnapshot(
    selected,
    `${selected?.kind ?? ""}|${selected?.format ?? ""}|${selected?.updated_at ?? ""}|${selected?.source ?? ""}`,
  );
  useEffect(() => {
    if (!editing) return;
    setName(String(editing.name ?? ""));
    setBody(String(editing.body ?? ""));
  }, [editing]);

  const save = useMutation({
    mutationFn: () => client.upsertReportTemplate(kind, format, { name, body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["report-templates"] });
      toast("Report template saved");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const reset = useMutation({
    mutationFn: () => client.deleteReportTemplate(kind, format),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["report-templates"] });
      toast("Reverted to built-in template");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <section className="admin-block">
      <h2 className="display panel-title">Report templates</h2>
      <p className="kicker">
        Organization overrides for technical/executive Markdown and HTML. Invalid MiniJinja is
        rejected. Delete restores the built-in template.
      </p>
      {templates.isError && (
        <QueryError
          message={(templates.error as Error).message}
          onRetry={() => void templates.refetch()}
        />
      )}
      <div className="row toolbar">
        <select aria-label="Report template kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="technical">technical</option>
          <option value="executive">executive</option>
        </select>
        <select
          aria-label="Report template format"
          value={format}
          onChange={(e) => setFormat(e.target.value)}
        >
          <option value="markdown">markdown</option>
          <option value="html">html</option>
        </select>
        <span className="chip">{String(selected?.source ?? "…")}</span>
      </div>
      <label className="field">
        <span>Name</span>
        <input className="search" value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="field">
        <span>Body</span>
        <textarea
          rows={12}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          className="mono"
        />
      </label>
      <div className="row">
        <button className="btn btn-primary" type="button" disabled={save.isPending} onClick={() => save.mutate()}>
          Save override
        </button>
        <button
          className="btn btn-danger"
          type="button"
          disabled={reset.isPending || selected?.source !== "organization"}
          onClick={() => {
            if (!window.confirm("Discard the organization override and revert to the built-in template?")) return;
            reset.mutate();
          }}
        >
          {reset.isPending ? "Reverting…" : "Revert to built-in"}
        </button>
      </div>
    </section>
  );
}
