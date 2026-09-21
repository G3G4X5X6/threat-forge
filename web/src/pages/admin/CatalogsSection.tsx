import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { prettyStatus } from "../../lib/copy";

export default function CatalogsSection() {
  return (
    <>
      <RulePacksPanel />
      <ControlPacksPanel />
      <PluginsPanel />
    </>
  );
}

function RulePacksPanel() {
  const packs = useQuery({ queryKey: ["rule-packs"], queryFn: client.rulePacks });
  const [packFilter, setPackFilter] = useState("");
  const visiblePacks = (packs.data ?? []).filter((p) => {
    const q = packFilter.trim().toLowerCase();
    if (!q) return true;
    return [p.name, p.pack_id, p.version, p.status]
      .map((v) => String(v ?? "").toLowerCase())
      .some((v) => v.includes(q));
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Rule packs</h2>
      <p className="kicker">
        Published pack versions available to Analyze. Packs are immutable once published; editing stays out of
        v1 scope.
      </p>
      <div className="row toolbar">
        <input
          className="search filter-input"
          value={packFilter}
          onChange={(e) => setPackFilter(e.target.value)}
          placeholder="Filter rule packs"
          aria-label="Filter rule packs"
        />
      </div>
      {packs.isError && (
        <QueryError message={(packs.error as Error).message} onRetry={() => void packs.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Pack</th>
            <th scope="col">ID</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {visiblePacks.length === 0 ? (
            <tr>
              <td colSpan={4} className="muted">
                No rule packs match this filter.
              </td>
            </tr>
          ) : (
            visiblePacks.map((p) => (
              <tr key={String(p.id)}>
                <td>{String(p.name)}</td>
                <td className="mono">{String(p.pack_id)}</td>
                <td>{String(p.version)}</td>
                <td>
                  <span className="chip">{prettyStatus(String(p.status))}</span>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function ControlPacksPanel() {
  const controlPacks = useQuery({ queryKey: ["control-packs"], queryFn: client.controlPacks });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Control packs</h2>
      <p className="kicker">Immutable published control pack versions seeded for the control catalog.</p>
      {controlPacks.isError && (
        <QueryError
          message={(controlPacks.error as Error).message}
          onRetry={() => void controlPacks.refetch()}
        />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Pack</th>
            <th scope="col">ID</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody>
          {(controlPacks.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={4} className="muted">
                No control packs registered.
              </td>
            </tr>
          ) : (
            (controlPacks.data ?? []).map((p) => (
              <tr key={String(p.id)}>
                <td>{String(p.name)}</td>
                <td className="mono">{String(p.pack_id)}</td>
                <td>{String(p.version)}</td>
                <td>
                  <span className="chip">{prettyStatus(String(p.status))}</span>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
    </section>
  );
}

function PluginsPanel() {
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: client.plugins });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Plugins</h2>
      <p className="kicker">
        Built-in plus optional manifests under the data-dir plugins folder. Denied capabilities are stripped.
      </p>
      {plugins.isError && (
        <QueryError message={(plugins.error as Error).message} onRetry={() => void plugins.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Plugin</th>
            <th scope="col">Capabilities</th>
          </tr>
        </thead>
        <tbody>
          {(plugins.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={2} className="muted">
                No plugins registered.
              </td>
            </tr>
          ) : (
            (plugins.data ?? []).map((p) => (
              <tr key={String(p.id)}>
                <td>
                  {String(p.name)} <span className="mono">{String(p.version)}</span>
                </td>
                <td>
                  {Array.isArray(p.capabilities) && p.capabilities.length
                    ? p.capabilities.join(", ")
                    : "none"}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
    </section>
  );
}
