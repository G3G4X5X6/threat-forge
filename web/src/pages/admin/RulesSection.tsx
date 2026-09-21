import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { client } from "../../api";
import QueryError from "../../components/QueryError";
import { prettyStatus } from "../../lib/copy";
import { useUi } from "../../store";

export default function RulesSection() {
  return <RuleVersionsPanel />;
}

function RuleVersionsPanel() {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const versions = useQuery({ queryKey: ["rule-versions"], queryFn: () => client.ruleVersions() });
  const projects = useQuery({ queryKey: ["projects"], queryFn: client.projects });
  const [packId, setPackId] = useState("core");
  const [ruleId, setRuleId] = useState("org.sample");
  const [version, setVersion] = useState("1.0.0");
  const [name, setName] = useState("Org sample rule");
  const [projectId, setProjectId] = useState("");
  const [modelId, setModelId] = useState("");
  const [simHits, setSimHits] = useState<Array<Record<string, unknown>> | null>(null);
  const models = useQuery({
    queryKey: ["models", projectId],
    queryFn: () => client.models(projectId),
    enabled: Boolean(projectId),
  });
  const [yaml, setYaml] = useState(
    `id: org.sample
version: 1.0.0
name: Org sample rule
scope:
  primary: application
match:
  element_types: [application]
conditions:
  all:
    - expr: element.internet_exposed == true
threat:
  severity: low
  stride: information-disclosure
evidence:
  template: "{{element.name}} is internet exposed"
`,
  );
  const create = useMutation({
    mutationFn: () =>
      client.createRuleVersion({
        pack_id: packId,
        rule_id: ruleId,
        version,
        name,
        yaml_text: yaml,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-versions"] });
      toast("Draft rule version created");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const publish = useMutation({
    mutationFn: (id: string) => client.publishRuleVersion(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-versions"] });
      toast("Rule version published");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const simulate = useMutation({
    mutationFn: () => client.simulateRule({ model_id: modelId, yaml_text: yaml }),
    onSuccess: (data) => {
      setSimHits(data.hits);
      toast(
        data.hit_count === 0
          ? "Simulate complete — no hits (not written to Review)"
          : `Simulate complete — ${data.hit_count} hit(s), read-only`,
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <section className="admin-block">
      <h2 className="display panel-title">Rule versions</h2>
      <p className="kicker">
        Create draft YAML rules, then publish with <span className="mono">rule.publish</span>. Published org
        rules are merged into Analyze. Simulate runs the draft against a model without writing candidates.
      </p>
      <form
        className="stack toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <div className="row">
          <input className="search field-xs" value={packId} onChange={(e) => setPackId(e.target.value)} aria-label="Pack id" placeholder="pack_id" />
          <input className="search field-sm" value={ruleId} onChange={(e) => setRuleId(e.target.value)} aria-label="Rule id" placeholder="rule_id" />
          <input className="search field-xs" value={version} onChange={(e) => setVersion(e.target.value)} aria-label="Version" placeholder="version" />
          <input className="search field-md" value={name} onChange={(e) => setName(e.target.value)} aria-label="Rule name" placeholder="name" />
          <button className="btn btn-primary" type="submit" disabled={create.isPending}>
            {create.isPending ? "Saving…" : "Save draft"}
          </button>
        </div>
        <textarea
          className="mono rule-editor"
          value={yaml}
          onChange={(e) => setYaml(e.target.value)}
          aria-label="Rule YAML"
        />
        <div className="row">
          <select
            aria-label="Simulate project"
            value={projectId}
            onChange={(e) => {
              setProjectId(e.target.value);
              setModelId("");
              setSimHits(null);
            }}
          >
            <option value="">Project for simulate</option>
            {(projects.data ?? []).map((p) => (
              <option key={String(p.id)} value={String(p.id)}>
                {String(p.name)}
              </option>
            ))}
          </select>
          <select
            aria-label="Simulate threat model"
            value={modelId}
            onChange={(e) => {
              setModelId(e.target.value);
              setSimHits(null);
            }}
            disabled={!projectId}
          >
            <option value="">Threat model</option>
            {(models.data ?? []).map((m) => (
              <option key={String(m.id)} value={String(m.id)}>
                {String(m.name)}
              </option>
            ))}
          </select>
          <button
            className="btn"
            type="button"
            disabled={!modelId || simulate.isPending}
            onClick={() => simulate.mutate()}
          >
            {simulate.isPending ? "Simulating…" : "Simulate (read-only)"}
          </button>
        </div>
      </form>
      {simHits && (
        <div className="stack toolbar">
          <p className="kicker">
            Simulate results — read-only, not written to Review ({simHits.length} hit
            {simHits.length === 1 ? "" : "s"})
          </p>
          <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Rule</th>
                <th scope="col">Title</th>
                <th scope="col">Severity</th>
                <th scope="col">Affected</th>
              </tr>
            </thead>
            <tbody>
              {simHits.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No hits
                  </td>
                </tr>
              ) : (
                simHits.map((hit, idx) => (
                  <tr key={`${String(hit.rule_id)}-${idx}`}>
                    <td className="mono">{String(hit.rule_id)}</td>
                    <td>{String(hit.title)}</td>
                    <td>{String(hit.severity)}</td>
                    <td className="mono">
                      {Array.isArray(hit.affected_element_ids)
                        ? hit.affected_element_ids.map(String).join(", ")
                        : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          </div>
        </div>
      )}
      {versions.isError && (
        <QueryError
          message={(versions.error as Error).message}
          onRetry={() => void versions.refetch()}
        />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Rule</th>
            <th scope="col">Pack</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {(versions.data ?? []).length === 0 ? (
            <tr>
              <td colSpan={5} className="muted">
                No rule versions yet.
              </td>
            </tr>
          ) : (
            (versions.data ?? []).map((row) => (
              <tr key={String(row.id)}>
                <td>
                  {String(row.name)} <span className="mono">{String(row.rule_id)}</span>
                </td>
                <td className="mono">{String(row.pack_id ?? "")}</td>
                <td>{String(row.version)}</td>
                <td>
                  <span className="chip">{prettyStatus(String(row.status))}</span>
                </td>
                <td>
                  {row.status === "draft" ? (
                    <button
                      className="btn"
                      type="button"
                      disabled={publish.isPending}
                      onClick={() => publish.mutate(String(row.id))}
                    >
                      {publish.isPending ? "Publishing…" : "Publish"}
                    </button>
                  ) : null}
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
