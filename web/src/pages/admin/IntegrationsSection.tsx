import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { client, type IntegrationDryRun, type IntegrationIssueResult } from "../../api";
import QueryError from "../../components/QueryError";
import { useUi } from "../../store";

/**
 * Admin surface for Jira/GitLab connectors.
 * Stores secret references only — never plaintext tokens.
 * Dry-run builds an issue payload. Live create and update resolve the secret reference
 * from the server environment; update reuses an existing linked issue reference.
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
  const [referenceId, setReferenceId] = useState("");
  const [dryResult, setDryResult] = useState<IntegrationDryRun | null>(null);
  const [liveResult, setLiveResult] = useState<IntegrationIssueResult | null>(null);

  const selectedConnector = useMemo(
    () => (connectors.data ?? []).find((row) => row.id === dryConnectorId),
    [connectors.data, dryConnectorId],
  );

  const selectedModelId = useMemo(() => {
    const id = dryRecordId.trim();
    if (!id) return "";
    if (drySource === "finding") {
      const row = (findingsInbox.data ?? []).find((item) => String(item.id) === id);
      return row ? String(row.model_id) : "";
    }
    const row = (remediationInbox.data ?? []).find((item) => String(item.id) === id);
    return row ? String(row.model_id) : "";
  }, [dryRecordId, drySource, findingsInbox.data, remediationInbox.data]);

  const linkedRefs = useQuery({
    queryKey: ["integration-linked-refs", selectedModelId, drySource, dryRecordId, dryConnectorId],
    enabled: Boolean(selectedModelId && dryConnectorId && dryRecordId.trim()),
    queryFn: async () => {
      const refs = await client.references(selectedModelId);
      const connector = selectedConnector;
      if (!connector) return [];
      const relatedType = drySource === "finding" ? "finding" : "remediation";
      const relatedId = dryRecordId.trim();
      const suffix = ` (${connector.kind})`;
      const base = connector.base_url.replace(/\/$/, "");
      return refs.filter((ref) => {
        if (String(ref.related_type) !== relatedType) return false;
        if (String(ref.related_id) !== relatedId) return false;
        const title = String(ref.title ?? "");
        const url = String(ref.url ?? "");
        if (!title.endsWith(suffix)) return false;
        return url === base || url.startsWith(`${base}/`);
      });
    },
  });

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
      void qc.invalidateQueries({ queryKey: ["integration-linked-refs"] });
      toast(`Issue ${result.issue_key} created`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const liveUpdate = useMutation({
    mutationFn: async () => {
      if (!dryConnectorId || !dryRecordId.trim()) {
        throw new Error("Choose a connector and a finding or remediation id");
      }
      const body = referenceId.trim() ? { reference_id: referenceId.trim() } : {};
      if (drySource === "finding") {
        return client.updateFindingIssue(dryConnectorId, dryRecordId.trim(), body);
      }
      return client.updateRemediationIssue(dryConnectorId, dryRecordId.trim(), body);
    },
    onSuccess: (result) => {
      setLiveResult(result);
      toast(`Issue ${result.issue_key} updated`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const busy = dryRun.isPending || liveCreate.isPending || liveUpdate.isPending;

  return (
    <section className="admin-block stack-lg">
      <h2 className="display panel-title">Integrations</h2>
      <p className="kicker">
        Jira and GitLab connectors store a secret reference only — never a plaintext token. Dry-run
        builds an issue payload. Live create and update resolve THREAT_FORGE_SECRET_* on the server from the connector secret reference. Create stores a new issue link as a model reference; update reuses an existing linked reference. Without that credential, live actions return a clear error.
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

      <h3 className="display subpanel-title">Issue payload, create, and update</h3>
      <p className="kicker">
        Dry-run builds the outbound create body. Create opens a remote issue. Update refreshes title and description on an issue already linked to the selected finding or remediation.
      </p>
      <div className="row toolbar toolbar-end">
        <label className="field field-md">
          <span>Connector</span>
          <select
            aria-label="Dry-run connector"
            value={dryConnectorId}
            onChange={(e) => {
              setDryConnectorId(e.target.value);
              setReferenceId("");
            }}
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
            onChange={(e) => {
              setDrySource(e.target.value as "finding" | "remediation");
              setDryRecordId("");
              setReferenceId("");
            }}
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
              onChange={(e) => {
                setDryRecordId(e.target.value);
                setReferenceId("");
              }}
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
              onChange={(e) => {
                setDryRecordId(e.target.value);
                setReferenceId("");
              }}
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
            onChange={(e) => {
              setDryRecordId(e.target.value);
              setReferenceId("");
            }}
            aria-label="Dry-run record id"
            placeholder="finding or remediation id"
          />
        </label>
        <label className="field field-md">
          <span>Linked issue</span>
          <select
            aria-label="Linked issue reference"
            value={referenceId}
            onChange={(e) => setReferenceId(e.target.value)}
          >
            <option value="">
              {(linkedRefs.data ?? []).length > 1
                ? "Select linked issue…"
                : (linkedRefs.data ?? []).length === 1
                  ? "Only linked issue (default)"
                  : "No linked issue yet"}
            </option>
            {(linkedRefs.data ?? []).map((ref) => (
              <option key={String(ref.id)} value={String(ref.id)}>
                {String(ref.title ?? ref.id)}
              </option>
            ))}
          </select>
        </label>
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() => dryRun.mutate()}
        >
          {dryRun.isPending ? "Running…" : "Dry-run"}
        </button>
        <button
          className="btn btn-primary"
          type="button"
          disabled={busy}
          onClick={() => liveCreate.mutate()}
        >
          {liveCreate.isPending ? "Creating…" : "Create issue"}
        </button>
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() => liveUpdate.mutate()}
        >
          {liveUpdate.isPending ? "Updating…" : "Update issue"}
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
            {liveResult.kind} · {liveResult.action} · {liveResult.issue_key} · {liveResult.note}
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
