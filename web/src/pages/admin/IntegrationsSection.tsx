import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client, type IntegrationDryRun, type IntegrationIssueResult } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

/**
 * Admin surface for Jira/GitLab connectors.
 * Stores secret references only — never plaintext tokens.
 * Dry-run builds an issue payload. Dry-run builds an issue payload. Live create resolves the secret reference from the server environment and stores the issue link.
 */
export default function IntegrationsSection() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const connectors = useQuery({
    queryKey: ["integration-connectors"],
    queryFn: client.listConnectors,
  });
  const findingsInbox = useQuery({
    queryKey: ["findings-inbox"],
    queryFn: client.findingsInbox,
  });
  const remediationInbox = useQuery({
    queryKey: ["remediation-inbox"],
    queryFn: client.remediationInbox,
  });

  const [kind, setKind] = useState("jira");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [projectKey, setProjectKey] = useState("");
  const [secretRef, setSecretRef] = useState("");

  const [dryConnectorId, setDryConnectorId] = useState("");
  const [drySource, setDrySource] = useState<"finding" | "remediation">("finding");
  const [dryRecordId, setDryRecordId] = useState("");
  const [dryResult, setDryResult] = useState<IntegrationDryRun | null>(null);
  const [liveResult, setLiveResult] = useState<IntegrationIssueResult | null>(null);

  const create = useMutation({
    mutationFn: () =>
      client.createConnector({
        kind,
        name: name.trim(),
        base_url: baseUrl.trim(),
        project_key: projectKey.trim() || undefined,
        secret_ref: secretRef.trim() || undefined,
        enabled: true,
      }),
    onSuccess: () => {
      setName("");
      setBaseUrl("");
      setProjectKey("");
      setSecretRef("");
      void qc.invalidateQueries({ queryKey: ["integration-connectors"] });
      toast("Connector created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const dryRun = useMutation({
    mutationFn: async () => {
      if (!dryConnectorId || !dryRecordId.trim()) {
        throw new Error("Choose a connector and a finding or remediation id");
      }
      if (drySource === "finding") {
        return client.dryRunFindingIssue(dryConnectorId, dryRecordId.trim());
      }
      return client.dryRunRemediationIssue(dryConnectorId, dryRecordId.trim());
    },
    onSuccess: (result) => {
      setDryResult(result);
      setLiveResult(null);
      toast("Dry-run payload ready");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const liveCreate = useMutation({
    mutationFn: async () => {
      if (!dryConnectorId || !dryRecordId.trim()) {
        throw new Error("Choose a connector and a finding or remediation id");
      }
      if (drySource === "finding") {
        return client.createFindingIssue(dryConnectorId, dryRecordId.trim());
      }
      return client.createRemediationIssue(dryConnectorId, dryRecordId.trim());
    },
    onSuccess: (result) => {
      setLiveResult(result);
      toast(`Issue ${result.issue_key} created`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <section className="admin-block stack-lg">
      <h2 className="display panel-title">Integrations</h2>
      <p className="kicker">
        Jira and GitLab connectors store a secret reference only — never a plaintext token. Dry-run
        builds an issue payload. Live create resolves THREAT_FORGE_SECRET_* on the server from the connector secret reference, opens the remote issue, and stores the link as a model reference. Without that credential, live create returns a clear error and does not pretend an issue was opened.
      </p>

      {connectors.isError && (
        <QueryError
          message={(connectors.error as Error).message}
          onRetry={() => void connectors.refetch()}
        />
      )}

      <form
        className="stack form-narrow"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <h3 className="display subpanel-title">New connector</h3>
        <div className="row toolbar toolbar-end">
          <label className="field field-sm">
            <span>Kind</span>
            <select aria-label="Connector kind" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="jira">jira</option>
              <option value="gitlab">gitlab</option>
            </select>
          </label>
          <label className="field field-md">
            <span>Name</span>
            <input
              className="search"
              value={name}
              onChange={(e) => setName(e.target.value)}
              aria-label="Connector name"
              required
            />
          </label>
        </div>
        <label className="field">
          <span>Base URL</span>
          <input
            className="search"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://jira.example.com"
            aria-label="Connector base URL"
            required
          />
        </label>
        <div className="row toolbar toolbar-end">
          <label className="field field-md">
            <span>Project key</span>
            <input
              className="search"
              value={projectKey}
              onChange={(e) => setProjectKey(e.target.value)}
              aria-label="Connector project key"
            />
          </label>
          <label className="field field-md">
            <span>Secret reference</span>
            <input
              className="search"
              value={secretRef}
              onChange={(e) => setSecretRef(e.target.value)}
              placeholder="vault:jira-api-token"
              aria-label="Connector secret reference"
            />
          </label>
        </div>
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create connector"}
        </button>
      </form>

      <h3 className="display subpanel-title">Connectors</h3>
      {connectors.isLoading && (
        <div className="busy" role="status" aria-busy="true">
          Loading connectors…
        </div>
      )}
      {!connectors.isLoading && (connectors.data ?? []).length === 0 && (
        <div className="empty">No connectors yet.</div>
      )}
      {(connectors.data ?? []).length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Name</th>
                <th scope="col">Base URL</th>
                <th scope="col">Project</th>
                <th scope="col">Secret ref</th>
                <th scope="col">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {(connectors.data ?? []).map((row) => (
                <tr key={row.id}>
                  <td>{row.kind}</td>
                  <td>{row.name}</td>
                  <td className="wrap-anywhere">{row.base_url}</td>
                  <td>{row.project_key ?? "—"}</td>
                  <td>{row.secret_ref ?? "—"}</td>
                  <td>{row.enabled ? "yes" : "no"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h3 className="display subpanel-title">Issue payload and create</h3>
      <p className="kicker">
        Builds the outbound issue body only. Live create is not performed from this screen.
      </p>
      <div className="row toolbar toolbar-end">
        <label className="field field-md">
          <span>Connector</span>
          <select
            aria-label="Dry-run connector"
            value={dryConnectorId}
            onChange={(e) => setDryConnectorId(e.target.value)}
          >
            <option value="">Select…</option>
            {(connectors.data ?? []).map((row) => (
              <option key={row.id} value={row.id}>
                {row.kind} · {row.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field field-sm">
          <span>Source</span>
          <select
            aria-label="Dry-run source"
            value={drySource}
            onChange={(e) => setDrySource(e.target.value as "finding" | "remediation")}
          >
            <option value="finding">finding</option>
            <option value="remediation">remediation</option>
          </select>
        </label>
        <label className="field field-md">
          <span>Record</span>
          {drySource === "finding" ? (
            <select
              aria-label="Dry-run finding"
              value={dryRecordId}
              onChange={(e) => setDryRecordId(e.target.value)}
            >
              <option value="">Select finding…</option>
              {(findingsInbox.data ?? []).map((row) => (
                <option key={String(row.id)} value={String(row.id)}>
                  {String(row.title)} · {String(row.model_name)}
                </option>
              ))}
            </select>
          ) : (
            <select
              aria-label="Dry-run remediation"
              value={dryRecordId}
              onChange={(e) => setDryRecordId(e.target.value)}
            >
              <option value="">Select remediation…</option>
              {(remediationInbox.data ?? []).map((row) => (
                <option key={String(row.id)} value={String(row.id)}>
                  {String(row.title)} · {String(row.model_name)}
                </option>
              ))}
            </select>
          )}
        </label>
        <label className="field field-md">
          <span>Or paste id</span>
          <input
            className="search"
            value={dryRecordId}
            onChange={(e) => setDryRecordId(e.target.value)}
            aria-label="Dry-run record id"
            placeholder="finding or remediation id"
          />
        </label>
        <button
          className="btn"
          type="button"
          disabled={dryRun.isPending || liveCreate.isPending}
          onClick={() => dryRun.mutate()}
        >
          {dryRun.isPending ? "Running…" : "Dry-run"}
        </button>
        <button
          className="btn btn-primary"
          type="button"
          disabled={dryRun.isPending || liveCreate.isPending}
          onClick={() => liveCreate.mutate()}
        >
          {liveCreate.isPending ? "Creating…" : "Create issue"}
        </button>
      </div>
      {dryResult ? (
        <div className="admin-block note">
          <div className="kicker">
            {dryResult.kind} · {dryResult.action} · {dryResult.note}
          </div>
          <pre className="mono wrap-anywhere pre-compact">
            {JSON.stringify(dryResult.payload, null, 2)}
          </pre>
        </div>
      ) : null}
      {liveResult ? (
        <div className="admin-block note">
          <div className="kicker">
            {liveResult.kind} · {liveResult.issue_key} · {liveResult.note}
          </div>
          <p>
            <a href={liveResult.issue_url} target="_blank" rel="noreferrer">
              {liveResult.issue_url}
            </a>
          </p>
        </div>
      ) : null}
    </section>
  );
}
