import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { RiskMethod } from "../../api";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function RiskModelsSection() {
  return <RiskModelsPanel />;
}

const METHODS: Array<{ method: RiskMethod; label: string; blurb: string }> = [
  {
    method: "dread",
    label: "DREAD",
    blurb: "Five factors — damage, reproducibility, exploitability, affected users, discoverability — each 1–10. The score is their sum (5–50). The platform default.",
  },
  {
    method: "cvss_31",
    label: "CVSS v3.1",
    blurb: "The eight base metrics, scored with the published formula to a base score of 0.0–10.0.",
  },
  {
    method: "matrix",
    label: "Likelihood × Impact",
    blurb: "Two axes, where the score is their product. A 5×5 reads 1–5 low, 6–10 medium, 11–15 high, 16+ critical.",
  },
];

function methodLabel(method: unknown): string {
  return METHODS.find((row) => row.method === method)?.label ?? String(method ?? "unknown");
}

function RiskModelsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const models = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const [asDefault, setAsDefault] = useState(true);
  const create = useMutation({
    mutationFn: ({ method, name }: { method: RiskMethod; name: string }) =>
      client.createRiskModel({
        name,
        version: "1.0.0",
        // The method is the only thing an organization has to choose: the server fills in that
        // method's own factors/axes and default ladder when the definition leaves them out, so a
        // custom ladder is an explicit addition rather than a requirement.
        definition: { method },
        is_default: asDefault,
      }),
    onSuccess: (_row, { name }) => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast(asDefault ? `${name} added and set as default` : `${name} added`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const setDefault = useMutation({
    mutationFn: (id: string) => client.setDefaultRiskModel(id),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["risk-models"] });
      toast(`${String(row.name)} is now the organization default`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Risk models</h2>
      <p className="kicker">
        Three scoring methods are supported and can run side by side. The organization default
        chooses which one new risks are scored with — candidate accept, risk override, and analysis
        run version labels all follow it — and the global DREAD model remains the fallback until an
        organization default is set. Any row can be promoted, including a global one: selecting a
        global model copies it into the organization, so the shared fallback is never changed.
      </p>
      <ul className="kicker">
        {METHODS.map((row) => (
          <li key={row.method}>
            <strong>{row.label}</strong> — {row.blurb}
          </li>
        ))}
      </ul>
      <div className="row row-wrap">
        {METHODS.map((row, index) => (
          <button
            key={row.method}
            className={index === 0 ? "btn btn-primary" : "btn"}
            type="button"
            onClick={() => create.mutate({ method: row.method, name: `${row.label} (org)` })}
            disabled={create.isPending}
          >
            {create.isPending ? "Adding…" : `Use ${row.label}`}
          </button>
        ))}
        <label className="check">
          <input
            type="checkbox"
            checked={asDefault}
            onChange={(e) => setAsDefault(e.target.checked)}
          />
          Set as organization default when created
        </label>
      </div>
      {models.isError && (
        <QueryError message={(models.error as Error).message} onRetry={() => void models.refetch()} />
      )}
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Method</th>
              <th scope="col">Name</th>
              <th scope="col">Version</th>
              <th scope="col">Scope</th>
              <th scope="col">Default</th>
              <th scope="col" />
            </tr>
          </thead>
          <tbody>
            {models.isLoading && (
              <tr>
                <td colSpan={6} className="empty-row">
                  <span className="busy" role="status" aria-busy="true">Loading risk models…</span>
                </td>
              </tr>
            )}
            {!models.isLoading && (models.data ?? []).length === 0 && (
              <tr>
                <td colSpan={6} className="empty-row">No risk models yet.</td>
              </tr>
            )}
            {(models.data ?? []).map((m) => {
              const method = parseMethod(String(m.definition_json ?? m.definition ?? ""));
              return (
                <tr key={String(m.id)}>
                  <td>{methodLabel(method)}</td>
                  <td>{String(m.name)}</td>
                  <td>{String(m.version)}</td>
                  <td>{m.organization_id ? "organization" : "global"}</td>
                  <td>
                    {m.is_default
                      ? m.organization_id
                        ? "organization default"
                        : "global fallback"
                      : "no"}
                  </td>
                  <td>
                    {m.is_default ? null : (
                      <button
                        className="btn"
                        type="button"
                        disabled={setDefault.isPending}
                        onClick={() => setDefault.mutate(String(m.id))}
                      >
                        {setDefault.isPending ? "Setting…" : "Set default"}
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/// The method a stored definition names, so the table can say which one a row scores with. A
/// definition written before the platform carried a method is the DREAD model it was.
function parseMethod(raw: string): RiskMethod {
  if (raw === "dread") return "dread";
  const text = raw.trim();
  if (!text.startsWith("{")) return "dread";
  try {
    const parsed = JSON.parse(text) as { method?: unknown };
    return parsed.method === "cvss_31" || parsed.method === "matrix" || parsed.method === "dread"
      ? parsed.method
      : "dread";
  } catch {
    return "dread";
  }
}
