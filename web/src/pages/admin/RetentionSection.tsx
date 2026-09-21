import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useRecordSnapshot } from "../../lib/record-snapshot";
import { useUi } from "../../store";

export default function RetentionSection() {
  return <RetentionPanel />;
}

function RetentionPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const policy = useQuery({ queryKey: ["retention-policy"], queryFn: client.retentionPolicy });
  const [auditDays, setAuditDays] = useState("365");
  const [reportDays, setReportDays] = useState("365");
  const [jobDays, setJobDays] = useState("90");
  const [analysisDays, setAnalysisDays] = useState("365");
  const policyEdit = useRecordSnapshot(
    policy.data,
    `${policy.data?.updated_at ?? ""}|${policy.data?.audit_routine_days ?? ""}`,
  );
  useEffect(() => {
    if (!policyEdit) return;
    setAuditDays(String(policyEdit.audit_routine_days ?? 365));
    setReportDays(String(policyEdit.reports_days ?? 365));
    setJobDays(String(policyEdit.jobs_days ?? 90));
    setAnalysisDays(String(policyEdit.analysis_runs_days ?? 365));
  }, [policyEdit]);

  const save = useMutation({
    mutationFn: () =>
      client.updateRetentionPolicy({
        audit_routine_days: Number(auditDays),
        reports_days: Number(reportDays),
        jobs_days: Number(jobDays),
        analysis_runs_days: Number(analysisDays),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["retention-policy"] });
      toast("Retention policy saved");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const purge = useMutation({
    mutationFn: () => client.purgeRetention(),
    onSuccess: (result) => {
      toast(
        `Purged audit=${result.deleted_audit_events} reports=${result.deleted_reports} jobs=${result.deleted_jobs} runs=${result.deleted_analysis_runs}`,
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <section className="admin-block">
      <h2 className="display panel-title">Retention policy</h2>
      <p className="kicker">
        Routine audit/events age out by policy. Critical security actions and sensitive resource types
        are retained. Purge runs immediately for this organization.
      </p>
      {policy.isError && (
        <QueryError message={(policy.error as Error).message} onRetry={() => void policy.refetch()} />
      )}
      <div className="row row-loose">
        <label className="field">
          <span>Routine audit days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={auditDays}
            onChange={(e) => setAuditDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Reports days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={reportDays}
            onChange={(e) => setReportDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Jobs days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={jobDays}
            onChange={(e) => setJobDays(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Analysis runs days</span>
          <input
            className="search field-xs"
            type="number"
            min={1}
            value={analysisDays}
            onChange={(e) => setAnalysisDays(e.target.value)}
          />
        </label>
      </div>
      <div className="row">
        <button className="btn btn-primary" type="button" disabled={save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? "Saving…" : "Save policy"}
        </button>
        <button
          className="btn btn-danger"
          type="button"
          disabled={purge.isPending}
          onClick={() => {
            if (!window.confirm("Permanently delete audit events, reports, jobs, and analysis runs past retention?")) {
              return;
            }
            purge.mutate();
          }}
        >
          {purge.isPending ? "Purging…" : "Run purge now"}
        </button>
      </div>
    </section>
  );
}
