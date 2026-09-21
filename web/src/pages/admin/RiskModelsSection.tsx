import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function RiskModelsSection() {
  return <RiskModelsPanel />;
}

function RiskModelsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const models = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const [asDefault, setAsDefault] = useState(false);
  const create = useMutation({
    mutationFn: () =>
      client.createRiskModel({
        name: "Compact 3x3",
        version: "1.0.0",
        definition: { likelihood: [1, 2, 3], impact: [1, 2, 3] },
        is_default: asDefault,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast(asDefault ? "3×3 model added and set as default" : "Risk model added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const setDefault = useMutation({
    mutationFn: (id: string) => client.setDefaultRiskModel(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast("Default risk model updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Risk models</h2>
      <p className="kicker">
        Organization default drives accept scoring, risk override, and analysis run version labels. Global 5×5
        remains the fallback when no org default is set.
      </p>
      <div className="row">
        <button className="btn btn-primary" onClick={() => create.mutate()} disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add 3×3 model"}
        </button>
        <label className="check">
          <input
            type="checkbox"
            checked={asDefault}
            onChange={(e) => setAsDefault(e.target.checked)}
          />
          Set as organization default on create
        </label>
      </div>
      {models.isError && (
        <QueryError message={(models.error as Error).message} onRetry={() => void models.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Version</th>
            <th scope="col">Default</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {models.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading risk models…</span>
              </td>
            </tr>
          )}
          {!models.isLoading && (models.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No risk models yet.</td>
            </tr>
          )}
          {(models.data ?? []).map((m) => (
            <tr key={String(m.id)}>
              <td>{String(m.name)}</td>
              <td>{String(m.version)}</td>
              <td>{m.is_default ? "yes" : "no"}</td>
              <td>
                {m.organization_id && !m.is_default ? (
                  <button
                    className="btn"
                    type="button"
                    disabled={setDefault.isPending}
                    onClick={() => setDefault.mutate(String(m.id))}
                  >
                    {setDefault.isPending ? "Setting…" : "Set default"}
                  </button>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}
