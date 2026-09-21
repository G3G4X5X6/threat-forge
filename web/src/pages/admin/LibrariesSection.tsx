import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

export default function LibrariesSection() {
  return (
    <>
      <LibrariesPanel />
      <TaxonomyPanel />
    </>
  );
}

function LibrariesPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const libraries = useQuery({ queryKey: ["libraries"], queryFn: () => client.libraries() });
  const [libraryId, setLibraryId] = useState("org-threat");
  const [name, setName] = useState("Org threat");
  const [severity, setSeverity] = useState("medium");
  const create = useMutation({
    mutationFn: () =>
      client.createLibrary({
        library_id: libraryId,
        name,
        severity,
        stride: "spoofing",
        taxonomy: [{ scheme: "STRIDE", key: "spoofing" }],
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["libraries"] });
      toast("Library item created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Threat libraries</h2>
        <p className="kicker">Global items are seeded; organization items can be added here. Project-scoped items are created from a Workspace Libraries tab.</p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input className="search field-sm" value={libraryId} onChange={(e) => setLibraryId(e.target.value)} aria-label="Library id" />
        <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Library name" />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
          <option value="low">low</option>
          <option value="medium">medium</option>
          <option value="high">high</option>
          <option value="critical">critical</option>
        </select>
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add org library item"}
        </button>
      </form>
      {libraries.isError && (
        <QueryError message={(libraries.error as Error).message} onRetry={() => void libraries.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">ID</th>
            <th scope="col">Scope</th>
            <th scope="col">Severity</th>
          </tr>
        </thead>
        <tbody>
          {libraries.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading libraries…</span>
              </td>
            </tr>
          )}
          {!libraries.isLoading && (libraries.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">No library items yet.</td>
            </tr>
          )}
          {(libraries.data ?? []).map((row) => (
            <tr key={String(row.id ?? row.library_id)}>
              <td>{String(row.name)}</td>
              <td className="mono">{String(row.library_id)}</td>
              <td>{String(row.scope ?? "global")}</td>
              <td>{String(row.severity ?? "—")}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function TaxonomyPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const taxonomy = useQuery({ queryKey: ["taxonomy"], queryFn: () => client.taxonomy() });
  const [scheme, setScheme] = useState("");
  const [key, setKey] = useState("");
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => client.createTaxonomy({ key, name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["taxonomy"] });
      setKey("");
      setName("");
      toast("Custom taxonomy item created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const rows = (taxonomy.data ?? []).filter((item) => {
    if (!scheme) return true;
    return String(item.scheme) === scheme;
  });
  const schemes = Array.from(
    new Set((taxonomy.data ?? []).map((item) => String(item.scheme))),
  ).sort();
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Taxonomy catalog</h2>
      <p className="kicker">
        Built-in STRIDE, CWE, CAPEC, OWASP, NIST, ISO, and ATT&CK references. Add Custom entries for org-specific
        mappings. Replace the Enterprise ATT&CK catalog from the ATT&amp;CK catalog card.
      </p>
      <form
        className="row toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <input
          className="search field-sm"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder="custom-key"
          aria-label="Custom taxonomy key"
          required
        />
        <input
          className="search field-lg"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Display name"
          aria-label="Custom taxonomy name"
          required
        />
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Adding…" : "Add Custom"}
        </button>
      </form>
      <div className="row toolbar">
        <select
          aria-label="Filter taxonomy scheme"
          value={scheme}
          onChange={(e) => setScheme(e.target.value)}
        >
          <option value="">All schemes</option>
          {schemes.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      {taxonomy.isError && (
        <QueryError
          message={(taxonomy.error as Error).message}
          onRetry={() => void taxonomy.refetch()}
        />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Scheme</th>
            <th scope="col">Key</th>
            <th scope="col">Name</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={3} className="muted">
                No taxonomy items match this filter.
              </td>
            </tr>
          ) : (
            rows.map((item) => (
              <tr key={String(item.id)}>
                <td>{String(item.scheme)}</td>
                <td className="mono">{String(item.key)}</td>
                <td>{String(item.name)}</td>
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
    </section>
  );
}
