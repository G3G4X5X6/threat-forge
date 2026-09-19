import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import * as Tabs from "@radix-ui/react-tabs";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import type { AuthUser, Candidate, EntityDiff, ImportDraft, Issue } from "../api";
import { client } from "../api";
import ArchitectureCanvas from "../canvas/ArchitectureCanvas";
import { cellClass, filterAttackTechniques, navigatorDownloadName } from "../lib/attack";
import {
  acceptedThreatForCandidate,
  affectedIdsForRecord,
  evidenceForRelated,
  issueOpenTarget,
  parseAffectedIds,
  riskBand,
  scenarioTitleForRisk,
  workChainForThreat,
  type LinkedRecord,
} from "../canvas/graph";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { useRecordSnapshot } from "../lib/record-snapshot";
import { EXAMPLE_MODEL, evidenceText, nextTransition, prettyStatus, reviewReasonValid, downloadBlob, downloadText, riskOverrideValid, RISK_TREAT_STRATEGIES, RISK_STATUSES, CONTROL_VERIFY_RESULTS, CONTROL_STATUSES, REMEDIATION_STATUSES, FINDING_STATUSES, THREAT_STATUSES, CANDIDATE_SEVERITIES, candidateSeverityValid, assetElementIds, publishBlocked } from "../lib/copy";
import { selectedQueryValue } from "../lib/inbox";
import {
  parseAnalysisPolicy,
  parseScheduleSelect,
  scheduleOptions,
  scheduleSelectValue,
  type AnalysisPolicy,
} from "../lib/analysis-policy";
import { commitBlockedMessage, describeTally, hasDiff, inventorySummary, previewLabels } from "../lib/import-draft";
import { explainCandidate, originForThreat, recommendationLines } from "../lib/explain";
import { useUi, type WorkspaceTab } from "../store";

function parseTaxonomy(row: Record<string, unknown> | undefined): Array<{ scheme: string; key: string }> {
  if (!row) return [];
  const raw = row.taxonomy ?? row.taxonomy_json ?? [];
  let items: unknown = raw;
  if (typeof raw === "string") {
    try {
      items = JSON.parse(raw);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(items)) return [];
  return items
    .map((item) => {
      if (!item || typeof item !== "object") return null;
      const scheme = String((item as { scheme?: string }).scheme ?? "").trim();
      const key = String((item as { key?: string }).key ?? "").trim();
      if (!scheme || !key) return null;
      return { scheme, key };
    })
    .filter((item): item is { scheme: string; key: string } => item !== null);
}

function formatTaxonomy(row: Record<string, unknown>): string {
  const mappings = parseTaxonomy(row);
  if (mappings.length === 0) return "—";
  return mappings.map((m) => `${m.scheme}/${m.key}`).join(", ");
}

const TABS: { id: WorkspaceTab; label: string; breakBefore?: boolean; primary?: boolean; overflow?: boolean }[] = [
  { id: "canvas", label: "Canvas", primary: true },
  { id: "candidates", label: "Review", primary: true },
  { id: "threats", label: "Threats", breakBefore: true },
  { id: "scenarios", label: "Scenarios" },
  { id: "risks", label: "Risks" },
  { id: "controls", label: "Controls" },
  { id: "findings", label: "Findings" },
  { id: "remediation", label: "Remediation" },
  { id: "runs", label: "Runs", overflow: true },
  { id: "revisions", label: "Revisions", overflow: true },
  { id: "assets", label: "Assets", overflow: true },
  { id: "evidence", label: "Evidence", overflow: true },
  { id: "libraries", label: "Libraries", overflow: true },
  { id: "reports", label: "Reports", overflow: true },
  { id: "attack", label: "ATT&CK", overflow: true },
  { id: "activity", label: "Activity", overflow: true },
  { id: "audit", label: "Audit", overflow: true },
];
const PINNED_TABS = TABS.filter((item) => !item.overflow);
const OVERFLOW_TABS = TABS.filter((item) => item.overflow);

export default function WorkspacePage({ user }: { user: AuthUser }) {
  const { modelId = "" } = useParams();
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const tab = useUi((s) => s.tab);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const overflowTab = OVERFLOW_TABS.find((item) => item.id === tab);
  const toast = useUi((s) => s.toast);
  const setExtraCommands = useUi((s) => s.setExtraCommands);
  const setIssues = useUi((s) => s.setIssues);
  useEffect(() => {
    const requested = searchParams.get("tab");
    if (requested && TABS.some((item) => item.id === requested)) {
      setTab(requested as WorkspaceTab);
    }
    const selected = selectedQueryValue(searchParams.get("selected"));
    if (selected) setSelectedId(selected);
  }, [searchParams, setTab, setSelectedId]);
  const model = useQuery({ queryKey: ["model", modelId], queryFn: () => client.model(modelId) });
  const validate = useMutation({
    mutationFn: () => client.validate(modelId),
    onSuccess: (data) => {
      setIssues(data.issues);
      const errors = data.issues.filter((i) => i.level === "error");
      toast(errors.length === 0 ? "Model is valid to analyze" : `${errors.length} validation errors`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const analyze = useMutation({
    mutationFn: async () => {
      const run = await client.analyze(modelId);
      await client.waitForAnalysis(run);
      return run;
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["runs", modelId] });
      void qc.invalidateQueries({ queryKey: ["attack-coverage", modelId] });
      if (tab !== "canvas") setTab("candidates");
      toast(tab === "canvas" ? "Analysis finished. Marks updated on the diagram." : "Analysis finished");
    },
    onError: (err: Error) => toast(err.message),
  });
  const loadExample = useMutation({
    mutationFn: async () => {
      await client.importModel(modelId, EXAMPLE_MODEL);
      return client.commitImportDraft(modelId);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast("Example architecture loaded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const exportModel = useMutation({
    mutationFn: (format: "yaml" | "markdown" | "html") => client.exportModel(modelId, format),
    onSuccess: (body, format) => {
      const slug = String(model.data?.name ?? "threat-model")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "");
      const ext = format === "markdown" ? "md" : format === "html" ? "html" : "yaml";
      const mime =
        format === "markdown" ? "text/markdown" : format === "html" ? "text/html" : "application/yaml";
      downloadText(`${slug || "threat-model"}.${ext}`, body, mime);
      toast(format === "yaml" ? "Architecture exported as YAML" : `Architecture exported as ${format}`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const downloadDiagram = useMutation({
    mutationFn: (format: "svg" | "png") => client.downloadDiagram(modelId, format),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const importFile = useMutation({
    mutationFn: (content: string) => client.importModel(modelId, content),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      toast("Import draft ready to review");
    },
    onError: (err: Error) => toast(err.message),
  });
  // `mutate` is stable across renders, so the callback only changes when the command palette
  // genuinely needs to re-register. Without this the effect below would re-run on every render.
  const importFileRun = importFile.mutate;
  const pickImportFile = useCallback(() => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept =
      ".yaml,.yml,.json,.md,.markdown,.html,.htm,.pdf,text/yaml,application/json,text/markdown,text/html,application/pdf";
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return;
      void file.text().then(
        (content) => importFileRun(content),
        (err: Error) => toast(err.message),
      );
    };
    input.click();
  }, [importFileRun, toast]);
  const lock = useMutation({
    mutationFn: () => (model.data?.architecture_locked ? client.unlock(modelId) : client.lock(modelId)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast(model.data?.architecture_locked ? "Architecture unlocked" : "Architecture locked");
    },
    onError: (err: Error) => toast(err.message),
  });
  const applyTemplate = useMutation({
    mutationFn: (templateId: string) => client.applyTemplate(modelId, templateId),
    onSuccess: (_data, templateId) => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast(`Template ${templateId} applied`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const templates = useQuery({ queryKey: ["templates"], queryFn: () => client.templates() });
  const step = nextTransition(String(model.data?.status ?? "draft"));
  const publishBlock = publishBlocked(step?.next, validate.data?.issues);
  const transition = useMutation({
    mutationFn: (status: string) => client.transition(modelId, status),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      toast("Model status updated");
    },
    onError: (err: Error) => toast(err.message),
  });

  const locked = Boolean(model.data?.architecture_locked);
  const analyzeRun = analyze.mutate;
  const validateRun = validate.mutate;
  const exampleRun = loadExample.mutate;
  const exportRun = exportModel.mutate;
  const diagramRun = downloadDiagram.mutate;
  const lockRun = lock.mutate;
  const templateList = templates.data ?? [];
  const applyTemplateRun = applyTemplate.mutate;
  useEffect(() => {
    const list = templates.data ?? [];
    setExtraCommands([
      { id: "analyze", label: "Analyze this model", run: () => analyzeRun() },
      { id: "validate", label: "Validate this model", run: () => validateRun() },
      { id: "export", label: "Export architecture as YAML", run: () => exportRun("yaml") },
      { id: "export-md", label: "Export architecture as Markdown", run: () => exportRun("markdown") },
      { id: "export-html", label: "Export architecture as HTML", run: () => exportRun("html") },
      { id: "diagram-svg", label: "Download diagram SVG", run: () => diagramRun("svg") },
      { id: "diagram-png", label: "Download diagram PNG", run: () => diagramRun("png") },
      { id: "import", label: "Import architecture from file", run: pickImportFile },
      { id: "example", label: "Load example architecture", run: () => exampleRun() },
      ...list.map((t) => ({
        id: `template-${String(t.id)}`,
        label: `Apply template: ${String(t.name ?? t.id)}`,
        run: () => applyTemplateRun(String(t.id)),
      })),
      {
        id: "lock",
        label: locked ? "Unlock architecture" : "Lock architecture",
        run: () => lockRun(),
      },
    ]);
    return () => setExtraCommands([]);
  }, [analyzeRun, applyTemplateRun, diagramRun, exampleRun, exportRun, lockRun, locked, pickImportFile, setExtraCommands, templates.data, validateRun]);

  return (
    <Shell user={user} title={String(model.data?.name ?? "Threat model")}>
      <div className="workspace">
        {model.isError && (
          <QueryError message={(model.error as Error).message} onRetry={() => void model.refetch()} />
        )}
        <ImportDraftPanel modelId={modelId} />
        {validate.data && <IssueStrip issues={validate.data.issues} />}
        <Tabs.Root
          className="workspace-tabs-root"
          value={tab}
          onValueChange={(value) => setTab(value as WorkspaceTab)}
        >
          <div className="workspace-chrome">
            <div className="workspace-tabs">
              <Tabs.List className="workspace-tablist" aria-label="Model views">
                {PINNED_TABS.flatMap((t) => [
                  t.breakBefore ? <span key={`${t.id}-break`} className="tab-break" aria-hidden="true" /> : null,
                  <Tabs.Trigger key={t.id} value={t.id} className={t.primary ? "tab-primary" : undefined}>
                    {t.label}
                  </Tabs.Trigger>,
                ])}
              </Tabs.List>
              <span className="tab-break" aria-hidden="true" />
              <DropdownMenu.Root>
                <DropdownMenu.Trigger
                  className="workspace-more"
                  data-active={overflowTab ? "true" : undefined}
                  aria-label={overflowTab?.label ?? "More views"}
                >
                  {overflowTab?.label ?? "More"}
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content className="menu workspace-more-menu" align="start" sideOffset={6}>
                    {OVERFLOW_TABS.map((item) => (
                      <DropdownMenu.Item
                        key={item.id}
                        className="menu-item"
                        aria-current={item.id === tab ? "page" : undefined}
                        onSelect={() => setTab(item.id)}
                      >
                        {item.label}
                      </DropdownMenu.Item>
                    ))}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
            </div>
            <div className="toolstrip">
              <span className="chip">{prettyStatus(String(model.data?.status ?? "draft"))}</span>
              {step && (
                <button
                  className="btn"
                  onClick={() => transition.mutate(step.next)}
                  disabled={transition.isPending || Boolean(publishBlock)}
                  title={publishBlock ?? undefined}
                >
                  {step.label}
                </button>
              )}
              <button className="btn" onClick={() => lock.mutate()} disabled={lock.isPending}>
                {locked ? "Unlock" : "Lock"}
              </button>
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <button className="btn" disabled={exportModel.isPending || !model.data}>
                    Export
                  </button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content className="menu" align="end" sideOffset={6}>
                    <DropdownMenu.Item className="menu-item" onSelect={() => exportModel.mutate("yaml")}>
                      YAML
                    </DropdownMenu.Item>
                    <DropdownMenu.Item className="menu-item" onSelect={() => exportModel.mutate("markdown")}>
                      Markdown
                    </DropdownMenu.Item>
                    <DropdownMenu.Item className="menu-item" onSelect={() => exportModel.mutate("html")}>
                      HTML
                    </DropdownMenu.Item>
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
              <button
                className="btn"
                onClick={pickImportFile}
                disabled={importFile.isPending || locked}
                title={locked ? "Unlock architecture to import" : undefined}
              >
                Import
              </button>
              <button className="btn" onClick={() => validate.mutate()} disabled={validate.isPending}>
                Validate
              </button>
              <DropdownMenu.Root>
                <DropdownMenu.Trigger
                  className="btn"
                  aria-label="Apply model template"
                  disabled={locked || applyTemplate.isPending || templateList.length === 0}
                  title={locked ? "Unlock architecture to apply a template" : "Apply a model template"}
                >
                  Template
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content className="menu" align="end" sideOffset={6}>
                    {templateList.length === 0 ? (
                      <div className="menu-meta">No templates available</div>
                    ) : (
                      templateList.map((t) => (
                        <DropdownMenu.Item
                          key={String(t.id)}
                          className="menu-item"
                          disabled={applyTemplate.isPending}
                          onSelect={() => applyTemplate.mutate(String(t.id))}
                        >
                          {String(t.name ?? t.id)}
                        </DropdownMenu.Item>
                      ))
                    )}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
              <button className="btn btn-primary" onClick={() => analyze.mutate()} disabled={analyze.isPending}>
                {analyze.isPending ? "Analyzing…" : "Analyze"}
              </button>
            </div>
          </div>
          <Tabs.Content className="workspace-panel" value="canvas">
            <ArchitectureCanvas
              modelId={modelId}
              locked={locked}
              profile={typeof model.data?.profile === "string" ? model.data.profile : null}
              onKitChange={(kit) => {
                void client.patchModel(modelId, { profile: kit }).then(
                  () => {
                    void qc.invalidateQueries({ queryKey: ["model", modelId] });
                  },
                  (err: Error) => toast(err.message),
                );
              }}
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="candidates">
            <Candidates modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="threats">
            <DomainWork
              modelId={modelId}
              kind="threat"
              empty="No accepted threats yet. Review a candidate to create the first threat."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="scenarios">
            <DomainWork
              modelId={modelId}
              kind="scenario"
              empty="Scenarios appear when a candidate is accepted."
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="risks">
            <Risks modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="controls">
            <Controls modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="findings">
            <Findings modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="remediation">
            <Remediation modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="runs">
            <RecordTable
              modelId={modelId}
              queryKey="runs"
              loader={client.runs}
              empty="Run Analyze to create an analysis history."
              header={
                <>
                  <AnalysisPolicyPanel modelId={modelId} model={model.data} />
                  <LatestAnalysisResults modelId={modelId} />
                </>
              }
            />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="revisions">
            <Revisions modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="assets">
            <AssetsData modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="evidence">
            <EvidencePanel modelId={modelId} />
            <ReferencesPanel modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="libraries">
            <Libraries modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="reports">
            <Reports modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="attack">
            <AttackMatrix modelId={modelId} modelName={String(model.data?.name ?? "")} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="activity">
            <Activity modelId={modelId} user={user} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="audit">
            <Audit modelId={modelId} />
          </Tabs.Content>
        </Tabs.Root>
      </div>
    </Shell>
  );
}

function ImportDraftPanel({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const draft = useQuery({
    queryKey: ["import-draft", modelId],
    queryFn: () => client.importDraft(modelId),
  });
  const commit = useMutation({
    mutationFn: () => client.commitImportDraft(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      void qc.invalidateQueries({ queryKey: ["runs", modelId] });
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      toast("Architecture committed from import");
    },
    onError: (err: Error) => toast(err.message),
  });
  const discard = useMutation({
    mutationFn: () => client.discardImportDraft(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      toast("Import draft discarded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const row = draft.data;
  if (!row) return null;
  const blocked = commitBlockedMessage(row.can_commit, row.issues);
  const busy = commit.isPending || discard.isPending;
  return (
    <section className="import-draft" id="import-draft" aria-label="Pending import">
      <div className="import-draft-head">
        <div>
          <strong>Pending import</strong>
          <p className="kicker">
            Live architecture is unchanged until you commit this {row.format.toUpperCase()} draft (
            {inventorySummary(row.summary)}).
          </p>
        </div>
        <div className="row">
          <button
            className="btn btn-primary"
            type="button"
            disabled={!row.can_commit || busy}
            onClick={() => commit.mutate()}
          >
            Commit architecture
          </button>
          <button className="btn" type="button" disabled={busy} onClick={() => discard.mutate()}>
            Discard draft
          </button>
        </div>
      </div>
      {blocked && <p className="kicker import-draft-block">{blocked}</p>}
      <div className="import-draft-counts">
        <span>{describeTally("Elements", row.diff.elements)}</span>
        <span>{describeTally("Flows", row.diff.flows)}</span>
        <span>{describeTally("Boundaries", row.diff.boundaries)}</span>
      </div>
      <ImportDiffLines draft={row} />
      {row.issues.length > 0 && (
        <div className="import-draft-issues">
          {row.issues.map((issue, index) => (
            <button
              key={`${issue.code}-${issue.path ?? index}`}
              className="btn"
              type="button"
              onClick={() => {
                if (!issue.path) return;
                setFocusIds([issue.path]);
                setTab("canvas");
              }}
            >
              {issue.level} {issue.code}
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

function ImportDiffLines({ draft }: { draft: ImportDraft }) {
  const groups: Array<{ title: string; diff: EntityDiff }> = [
    { title: "Elements", diff: draft.diff.elements },
    { title: "Flows", diff: draft.diff.flows },
    { title: "Boundaries", diff: draft.diff.boundaries },
  ];
  const visible = groups.filter((group) => hasDiff(group.diff));
  if (visible.length === 0) {
    return <p className="kicker">No architecture changes versus the live model.</p>;
  }
  return (
    <div className="import-draft-diff">
      {visible.map((group) => (
        <p key={group.title}>
          <b>{group.title}.</b>
          {group.diff.added.length > 0 ? ` Added ${previewLabels(group.diff.added)}.` : ""}
          {group.diff.removed.length > 0 ? ` Removed ${previewLabels(group.diff.removed)}.` : ""}
          {group.diff.changed.length > 0 ? ` Changed ${previewLabels(group.diff.changed)}.` : ""}
        </p>
      ))}
    </div>
  );
}

function IssueStrip({ issues }: { issues: Issue[] }) {
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const setSelectedId = useUi((s) => s.setSelectedId);
  if (issues.length === 0) {
    return (
      <div className="kicker" style={{ padding: "8px 16px" }}>
        Validation passed. The model can be analyzed.
      </div>
    );
  }
  return (
    <div className="kicker" style={{ padding: "8px 16px", display: "flex", flexWrap: "wrap", gap: 8 }}>
      {issues.map((issue, index) => (
        <button
          key={`${issue.code}-${issue.path ?? index}`}
          className="btn"
          type="button"
          onClick={() => {
            const target = issueOpenTarget(issue);
            if (!target) return;
            setFocusIds(target.focusIds);
            setSelectedId(target.selectedId);
            setTab(target.tab);
          }}
        >
          {issue.level} {issue.code}
        </button>
      ))}
    </div>
  );
}

function CandidateExplanation({ raw }: { raw: string }) {
  const parsed = explainCandidate(raw);
  if (!parsed) {
    return null;
  }
  return (
    <div className="explain">
      <div className="kicker">Why this candidate</div>
      {parsed.stride ? <div className="mono kicker">STRIDE {prettyStatus(parsed.stride)}</div> : null}
      {parsed.ruleVersion ? <div className="mono kicker">rule v{parsed.ruleVersion}</div> : null}
      {parsed.conditions.length > 0 ? (
        <ul className="explain-list">
          {parsed.conditions.map((row) => (
            <li key={row.expr} className="mono">
              {row.expr} → {row.actual}
            </li>
          ))}
        </ul>
      ) : (
        <p className="kicker">No evaluated conditions recorded.</p>
      )}
      {parsed.citations.length > 0 ? (
        <ul className="explain-list">
          {parsed.citations.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function CandidateRecommendations({ raw }: { raw: string }) {
  const lines = recommendationLines(raw ?? "");
  if (lines.length === 0) return null;
  return (
    <div className="explain">
      <div className="kicker">Recommendations</div>
      <ul className="explain-list">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </div>
  );
}

function ThreatOriginView({ origin }: { origin: ReturnType<typeof originForThreat<Candidate>> }) {
  if (origin.kind === "candidate") {
    return (
      <div className="stack" style={{ gap: 8 }}>
        <div className="mono kicker">{origin.candidate.rule_id}</div>
        <CandidateExplanation raw={origin.candidate.explanation_json} />
        <CandidateRecommendations raw={origin.candidate.recommendations_json} />
      </div>
    );
  }
  if (origin.kind === "library") {
    return (
      <p className="kicker">
        {origin.libraryId ? `Created from library \`${origin.libraryId}\`.` : "Created from the threat library."}
      </p>
    );
  }
  if (origin.kind === "missing") {
    return <p className="kicker">The originating candidate is no longer on this model.</p>;
  }
  if (origin.kind === "manual") {
    return (
      <p className="kicker">
        Recorded by hand. No rule fired and no threat library item was instantiated, so there is no
        rule explanation to show.
      </p>
    );
  }
  return null;
}

function RuleExceptions({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const [ruleId, setRuleId] = useState("");
  const [reason, setReason] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const q = useQuery({
    queryKey: ["rule-exceptions", modelId],
    queryFn: () => client.ruleExceptions(modelId),
  });
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`exception-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, q.data]);
  const create = useMutation({
    mutationFn: () =>
      client.createRuleException(modelId, {
        rule_id: ruleId.trim(),
        reason: reason.trim(),
        expires_at: expiresAt.trim() || undefined,
      }),
    onSuccess: () => {
      setRuleId("");
      setReason("");
      setExpiresAt("");
      void qc.invalidateQueries({ queryKey: ["rule-exceptions", modelId] });
      toast("Rule exception recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteRuleException(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-exceptions", modelId] });
      toast("Rule exception removed");
    },
    onError: (err: Error) => toast(err.message),
  });
  return (
    <section style={{ marginTop: 16 }}>
      <div className="kicker">Rule exceptions</div>
      <p className="muted" style={{ margin: "6px 0 10px" }}>
        An active exception keeps Analyze from opening new candidates for that rule on this model. Existing pending rows stay until review. An expired timestamp no longer skips the rule.
      </p>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <input
          className="search"
          style={{ maxWidth: 280 }}
          value={ruleId}
          onChange={(e) => setRuleId(e.target.value)}
          aria-label="Rule exception id"
          placeholder="rule id"
        />
        <input
          className="search"
          style={{ maxWidth: 320 }}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          aria-label="Rule exception reason"
          placeholder="Why this rule should not fire"
        />
        <input
          className="search"
          style={{ maxWidth: 240 }}
          value={expiresAt}
          onChange={(e) => setExpiresAt(e.target.value)}
          aria-label="Rule exception expires"
          placeholder="Expires RFC3339 or blank"
        />
        <button
          className="btn"
          type="button"
          disabled={create.isPending || !ruleId.trim() || !reason.trim()}
          onClick={() => create.mutate()}
        >
          Record exception
        </button>
      </div>
      {(q.data ?? []).length > 0 && (
        <ul className="stack" style={{ marginTop: 10 }}>
          {(q.data ?? []).map((row) => (
            <li
              key={String(row.id)}
              id={`exception-${String(row.id)}`}
              className="row"
              data-selected={selectedId === String(row.id) ? "true" : undefined}
              style={{ justifyContent: "space-between" }}
            >
              <span>
                <strong>{String(row.rule_id)}</strong>
                {" — "}
                {String(row.reason)}
                {row.expires_at ? ` — expires ${String(row.expires_at)}` : ""}
              </span>
              <button className="btn" type="button" onClick={() => remove.mutate(String(row.id))}>
                Remove exception
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Candidates({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const [filter, setFilter] = useState("");
  const [reason, setReason] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [severity, setSeverity] = useState("medium");
  const [assignee, setAssignee] = useState("");
  const q = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const act = useMutation({
    mutationFn: ({ id, action, reason }: { id: string; action: "accept" | "reject" | "suppress"; reason?: string }) => {
      if (action === "accept") return client.accept(id);
      if (action === "reject") return client.reject(id, reason ?? "");
      return client.suppress(id, reason ?? "");
    },
    onSuccess: async (_, vars) => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      setReason("");
      if (vars.action === "accept") {
        const threats = await client.threats(modelId);
        qc.setQueryData(["threats", modelId], threats);
        const created = acceptedThreatForCandidate(vars.id, threats);
        if (created) setSelectedId(String(created.id));
        setTab("threats");
      }
      toast(vars.action === "accept" ? "Candidate accepted as a threat" : `Candidate ${vars.action}ed`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const patch = useMutation({
    mutationFn: ({ id, severity, assignee }: { id: string; severity: string; assignee: string }) =>
      client.patchCandidate(id, { severity, assignee }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["candidates-inbox"] });
      toast("Candidate updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const bulk = useMutation({
    mutationFn: ({
      action,
      ids,
      reason,
    }: {
      action: "accept" | "reject" | "suppress";
      ids: string[];
      reason?: string;
    }) => client.bulkReview(action, ids, reason),
    onSuccess: async (_, vars) => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["candidates-inbox"] });
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      setReason("");
      setPicked([]);
      if (vars.action === "accept") setTab("threats");
      toast(`Reviewed ${vars.ids.length} candidates`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const rows = useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (q.data ?? []).filter(
      (c) =>
        c.title.toLowerCase().includes(query) ||
        c.rule_id.toLowerCase().includes(query) ||
        c.severity.toLowerCase().includes(query) ||
        (c.assignee ?? "").toLowerCase().includes(query),
    );
  }, [filter, q.data]);
  const selected = rows.find((c) => c.id === selectedId) ?? rows[0];
  const pending = rows.filter((c) => c.status === "candidate");
  const candidateEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.severity ?? ""}|${selected?.assignee ?? ""}`,
  );
  useEffect(() => {
    if (!candidateEdit) return;
    setSeverity(candidateEdit.severity);
    setAssignee(candidateEdit.assignee ?? "");
  }, [candidateEdit]);
  const review = (action: "accept" | "reject" | "suppress") => {
    if (!selected) return;
    if (!reviewReasonValid(action, reason)) {
      toast(action === "suppress" ? "Suppression requires a reason" : "Rejection requires a reason");
      return;
    }
    act.mutate({ id: selected.id, action, reason: reason.trim() || undefined });
  };
  const saveEdits = () => {
    if (!selected || selected.status !== "candidate") return;
    if (!candidateSeverityValid(severity)) {
      toast("Severity must be info, low, medium, high, or critical");
      return;
    }
    patch.mutate({ id: selected.id, severity, assignee });
  };
  const bulkReview = (action: "accept" | "reject" | "suppress") => {
    const ids = picked.filter((id) => pending.some((row) => row.id === id));
    if (ids.length === 0) {
      toast("Select at least one pending candidate");
      return;
    }
    if (!reviewReasonValid(action, reason)) {
      toast(action === "suppress" ? "Suppression requires a reason" : "Rejection requires a reason");
      return;
    }
    bulk.mutate({ action, ids, reason: reason.trim() || undefined });
  };
  const togglePicked = (id: string, on: boolean) => {
    setPicked((prev) => (on ? Array.from(new Set([...prev, id])) : prev.filter((item) => item !== id)));
  };
  const allPendingPicked = pending.length > 0 && pending.every((row) => picked.includes(row.id));
  const busy = act.isPending || patch.isPending || bulk.isPending;

  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }

  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <input
          className="search"
          style={{ maxWidth: 360 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by title, rule, or severity"
        />
        <RuleExceptions modelId={modelId} />
        {pending.length > 0 && (
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn btn-primary" type="button" disabled={busy} onClick={() => bulkReview("accept")}>
              Bulk accept
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => bulkReview("reject")}>
              Bulk reject
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => bulkReview("suppress")}>
              Bulk suppress
            </button>
            <span className="kicker">{picked.filter((id) => pending.some((row) => row.id === id)).length} selected</span>
          </div>
        )}
        {q.isLoading && <div className="busy">Loading candidates…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">No candidates. Draw architecture, then run Analyze.</div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>
                  <input
                    type="checkbox"
                    aria-label="Select all pending candidates"
                    checked={allPendingPicked}
                    disabled={pending.length === 0}
                    onChange={(e) => setPicked(e.target.checked ? pending.map((row) => row.id) : [])}
                  />
                </th>
                <th>Candidate</th>
                <th>Rule</th>
                <th>Severity</th>
                <th>Assignee</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c: Candidate) => (
                <tr
                  key={c.id}
                  data-clickable="true"
                  data-selected={c.id === selected?.id}
                  onClick={() => setSelectedId(c.id)}
                >
                  <td>
                    <input
                      type="checkbox"
                      aria-label="Select candidate"
                      disabled={c.status !== "candidate"}
                      checked={picked.includes(c.id)}
                      onClick={(e) => e.stopPropagation()}
                      onChange={(e) => togglePicked(c.id, e.target.checked)}
                    />
                  </td>
                  <td>{c.title}</td>
                  <td className="mono">{c.rule_id}</td>
                  <td>
                    <span className={`chip chip-${c.severity}`}>{c.severity}</span>
                  </td>
                  <td>{c.assignee || "—"}</td>
                  <td>{prettyStatus(c.status)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <aside className="inspector">
        {!selected && <div className="empty">Select a candidate to read its evidence.</div>}
        {selected && (
          <>
            <h3 className="display" style={{ margin: 0, fontSize: 22 }}>
              {selected.title}
            </h3>
            <div className="mono kicker">{selected.rule_id}</div>
            {selected.rule_pack_version ? (
              <div className="mono kicker">packs {selected.rule_pack_version}</div>
            ) : null}
            <p>{evidenceText(selected.evidence_json)}</p>
            <CandidateExplanation raw={selected.explanation_json} />
            <CandidateRecommendations raw={selected.recommendations_json} />
            {selected.suppression_reason ? (
              <p className="kicker">
                Review reason: {selected.suppression_reason}
              </p>
            ) : null}
            {selected.status === "candidate" && (
              <>
                <label className="field">
                  <span>Severity</span>
                  <select
                    aria-label="Candidate severity"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                  >
                    {CANDIDATE_SEVERITIES.map((value) => (
                      <option key={value} value={value}>
                        {value}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  <span>Assignee</span>
                  <input
                    value={assignee}
                    onChange={(e) => setAssignee(e.target.value)}
                    placeholder="Owner or team"
                    aria-label="Assignee"
                  />
                </label>
                <button className="btn" type="button" disabled={busy} onClick={saveEdits}>
                  Save review edits
                </button>
                <label className="field">
                  <span>Reject / suppress reason</span>
                  <textarea
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Required for reject and suppress"
                    rows={3}
                    aria-label="Reject or suppress reason"
                  />
                </label>
                <div className="row">
                  <button className="btn btn-primary" onClick={() => review("accept")} disabled={busy}>
                    Accept
                  </button>
                  <button className="btn" onClick={() => review("reject")} disabled={busy}>
                    Reject
                  </button>
                  <button className="btn" onClick={() => review("suppress")} disabled={busy}>
                    Suppress
                  </button>
                </div>
              </>
            )}
            <button
              className="btn"
              onClick={() => {
                setFocusIds(parseAffectedIds(selected.affected_element_ids_json));
                setTab("canvas");
              }}
            >
              Show on canvas
            </button>
          </>
        )}
      </aside>
    </div>
  );
}

type DomainKind = "threat" | "scenario" | "finding" | "risk" | "control" | "remediation";

function useWorkCatalog(modelId: string) {
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({ queryKey: ["scenarios", modelId], queryFn: () => client.scenarios(modelId) });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const findings = useQuery({ queryKey: ["findings", modelId], queryFn: () => client.findings(modelId) });
  const remediations = useQuery({ queryKey: ["remediation", modelId], queryFn: () => client.remediation(modelId) });
  const evidence = useQuery({ queryKey: ["evidence", modelId], queryFn: () => client.evidence(modelId) });
  return {
    threats: threats.data ?? [],
    scenarios: scenarios.data ?? [],
    risks: risks.data ?? [],
    controls: controls.data ?? [],
    findings: findings.data ?? [],
    remediations: remediations.data ?? [],
    evidence: evidence.data ?? [],
  };
}

function threatIdOf(kind: DomainKind, row: Record<string, unknown>, catalog: ReturnType<typeof useWorkCatalog>): string {
  if (kind === "threat") return String(row.id ?? "");
  if (kind === "remediation") {
    const finding = catalog.findings.find((item) => String(item.id) === String(row.finding_id ?? ""));
    return String(finding?.threat_id ?? "");
  }
  return String(row.threat_id ?? "");
}

function evidenceLines(
  kind: DomainKind,
  row: Record<string, unknown>,
  catalog: ReturnType<typeof useWorkCatalog>,
): string[] {
  const localKind = kind === "control" ? "control" : kind;
  const local = evidenceForRelated(localKind, String(row.id ?? ""), catalog.evidence).map((item) =>
    evidenceText(item.body),
  );
  const threatId = threatIdOf(kind, row, catalog);
  const fromThreatRecords = evidenceForRelated("threat", threatId, catalog.evidence).map((item) =>
    evidenceText(item.body),
  );
  const threat = catalog.threats.find((item) => String(item.id) === threatId);
  const fromThreat = evidenceText(String(threat?.description ?? ""));
  const fromRow = evidenceText(String(row.description ?? row.notes ?? ""));
  return [...local, ...fromThreatRecords, fromThreat, fromRow].filter(Boolean);
}

function chainFor(
  kind: DomainKind,
  row: Record<string, unknown>,
  catalog: ReturnType<typeof useWorkCatalog>,
): LinkedRecord[] {
  const threatId = threatIdOf(kind, row, catalog);
  const threat = catalog.threats.find((item) => String(item.id) === threatId);
  const parent: LinkedRecord[] =
    kind !== "threat" && threat
      ? [
          {
            kind: "threat",
            id: String(threat.id),
            title: String(threat.title ?? threat.id),
            status: String(threat.status ?? ""),
            severity: String(threat.severity ?? ""),
            tab: "threats",
          },
        ]
      : [];
  return [
    ...parent,
    ...workChainForThreat(threatId, catalog).filter((item) => !(item.kind === kind && item.id === String(row.id))),
  ];
}

function WorkInspector({
  modelId,
  kind,
  selected,
  catalog,
  empty,
  actions,
}: {
  modelId: string;
  kind: DomainKind;
  selected: Record<string, unknown> | undefined;
  catalog: ReturnType<typeof useWorkCatalog>;
  empty: string;
  actions?: ReactNode;
}) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const [note, setNote] = useState("");
  const originQuery = useQuery({
    queryKey: ["candidates", modelId],
    queryFn: () => client.candidates(modelId),
    enabled: kind === "threat",
  });
  const addEvidence = useMutation({
    mutationFn: () => {
      if (!selected) throw new Error("Select a record first");
      const text = note.trim();
      if (!text) throw new Error("Evidence note is required");
      return client.createEvidence(modelId, {
        kind: "note",
        title: `Note on ${kind}`,
        body: JSON.stringify({ text }),
        related_type: kind === "control" ? "control" : kind,
        related_id: String(selected.id),
      });
    },
    onSuccess: () => {
      setNote("");
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      toast("Evidence recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const removeRecord = useMutation({
    mutationFn: (id: string) => {
      const remove = {
        threat: client.deleteThreat,
        scenario: client.deleteScenario,
        risk: client.deleteRisk,
        control: client.deleteControl,
        finding: client.deleteFinding,
        remediation: client.deleteRemediation,
      }[kind];
      return remove(id);
    },
    onSuccess: () => {
      // Removal can clear or re-point linked work, so refresh every list on the model.
      for (const key of ["threats", "scenarios", "risks", "controls", "findings", "remediation"]) {
        void qc.invalidateQueries({ queryKey: [key, modelId] });
      }
      setSelectedId("");
      toast(`${kind} removed`);
    },
    onError: (err: Error) => toast(err.message),
  });
  if (!selected) {
    return (
      <aside className="inspector">
        <div className="empty">{empty}</div>
      </aside>
    );
  }
  const title = String(selected.title ?? selected.control_id ?? selected.id);
  const status = String(selected.status ?? "");
  const score = Number(selected.final_score);
  const severity =
    kind === "risk" && Number.isFinite(score) ? riskBand(score) : String(selected.severity ?? "");
  const scoreLabel = kind === "risk" && Number.isFinite(score) ? String(score) : "";
  const stride = String(selected.stride ?? "");
  const actor = String(selected.actor ?? "");
  const scenarioLabel = kind === "risk" ? scenarioTitleForRisk(selected, catalog.scenarios) : null;
  const evidence = evidenceLines(kind, selected, catalog);
  const chain = chainFor(kind, selected, catalog);
  const focusIds = affectedIdsForRecord(selected, catalog);
  return (
    <aside className="inspector">
      <div className="kicker">{kind}</div>
      <h3 className="display" style={{ margin: 0, fontSize: 22 }}>
        {title}
      </h3>
      <div className="row">
        {severity ? <span className={`chip chip-${severity}`}>{scoreLabel || severity}</span> : null}
        {status ? <span className="chip">{prettyStatus(status)}</span> : null}
        {stride ? <span className="chip">{prettyStatus(stride)}</span> : null}
      </div>
      {actor ? <p className="kicker">Actor {actor}</p> : null}
      {kind === "risk" ? (
        <p className="kicker">
          {scenarioLabel === null
            ? "No scenario"
            : scenarioLabel === "missing"
              ? "Scenario missing"
              : `Scenario ${scenarioLabel}`}
        </p>
      ) : null}
      {evidence.length > 0
        ? evidence.map((line, index) => <p key={`${index}-${line.slice(0, 32)}`}>{line}</p>)
        : <p className="kicker">No evidence recorded for this record.</p>}
      {kind === "threat" && originQuery.isSuccess ? (
        <ThreatOriginView
          origin={originForThreat(
            {
              candidate_id: typeof selected.candidate_id === "string" ? selected.candidate_id : null,
              generated_by: typeof selected.generated_by === "string" ? selected.generated_by : null,
              library_id: typeof selected.library_id === "string" ? selected.library_id : null,
            },
            originQuery.data,
          )}
        />
      ) : null}
      <label className="field">
        <span>Add evidence note</span>
        <textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={3}
          placeholder="Cite what you observed — do not invent findings"
          aria-label="Evidence note"
        />
      </label>
      <button
        className="btn"
        type="button"
        disabled={addEvidence.isPending || !note.trim()}
        onClick={() => addEvidence.mutate()}
      >
        Save evidence
      </button>
      {actions}
      <button
        className="btn"
        type="button"
        disabled={removeRecord.isPending}
        onClick={() => removeRecord.mutate(String(selected.id))}
        aria-label={`Remove ${kind}`}
      >
        Remove {kind}
      </button>
      {focusIds.length > 0 && (
        <button
          className="btn"
          type="button"
          onClick={() => {
            setFocusIds(focusIds);
            setTab("canvas");
          }}
        >
          Show on canvas
        </button>
      )}
      {chain.length > 0 && (
        <div className="linked">
          <div className="kicker">Linked work</div>
          {chain.map((row) => (
            <button
              key={`${row.kind}-${row.id}`}
              className="btn"
              type="button"
              onClick={() => {
                setSelectedId(row.id);
                setTab(row.tab);
              }}
            >
              <span className="kicker">{row.kind}</span>
              {row.title}
              {row.status ? <span className="kicker"> {prettyStatus(row.status)}</span> : null}
            </button>
          ))}
        </div>
      )}
    </aside>
  );
}

function AttackMatrix({ modelId, modelName }: { modelId: string; modelName: string }) {
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const toast = useUi((s) => s.toast);
  const coverage = useQuery({
    queryKey: ["attack-coverage", modelId],
    queryFn: () => client.attackCoverage(modelId),
  });
  const exportLayer = useMutation({
    mutationFn: () => client.attackNavigator(modelId),
    onSuccess: (layer) => {
      downloadText(
        navigatorDownloadName(modelName),
        JSON.stringify(layer, null, 2),
        "application/json",
      );
      toast("Navigator layer exported");
    },
    onError: (err: Error) => toast(err.message),
  });
  const openCell = (status: string, candidateIds: string[], threatIds: string[]) => {
    if (status === "candidate" && candidateIds[0]) {
      setSelectedId(candidateIds[0]);
      setTab("candidates");
      return;
    }
    if (status === "threat" && threatIds[0]) {
      setSelectedId(threatIds[0]);
      setTab("threats");
    }
  };

  if (coverage.isError) {
    return (
      <QueryError
        message={(coverage.error as Error).message}
        onRetry={() => void coverage.refetch()}
      />
    );
  }

  return (
    <div className="workspace-body">
      <div className="page attack-matrix" id="attack-matrix">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-end" }}>
          <div>
            <h2 className="display" style={{ fontSize: 22 }}>
              ATT&amp;CK coverage
            </h2>
            <p className="kicker">
              Enterprise {coverage.data?.spec_version ?? "…"} · mapped techniques, not an attack path
            </p>
          </div>
          <button
            className="btn"
            type="button"
            disabled={exportLayer.isPending}
            onClick={() => exportLayer.mutate()}
          >
            Export Navigator
          </button>
        </div>
        {coverage.isLoading && <div className="busy">Loading ATT&amp;CK matrix…</div>}
        <div className="attack-grid">
          {(coverage.data?.tactics ?? []).map((tactic) => (
            <section key={tactic.key} className="attack-column">
              <h3>
                {tactic.name}
                <span className="kicker">{tactic.key}</span>
              </h3>
              {tactic.techniques.map((technique) => (
                <div key={technique.key} className="attack-tech">
                  <button
                    type="button"
                    className={cellClass(technique.status)}
                    disabled={technique.status === "none"}
                    onClick={() =>
                      openCell(technique.status, technique.candidate_ids, technique.threat_ids)
                    }
                  >
                    <strong>{technique.key}</strong>
                    <span>{technique.name}</span>
                  </button>
                  {technique.subtechniques.map((sub) => (
                    <button
                      key={sub.key}
                      type="button"
                      className={`${cellClass(sub.status)} attack-cell-sub`}
                      disabled={sub.status === "none"}
                      onClick={() => openCell(sub.status, sub.candidate_ids, sub.threat_ids)}
                    >
                      <strong>{sub.key}</strong>
                      <span>{sub.name}</span>
                    </button>
                  ))}
                </div>
              ))}
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}

function DomainWork({ modelId, kind, empty }: { modelId: string; kind: "threat" | "scenario"; empty: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [filter, setFilter] = useState("");
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const queryKey = kind === "threat" ? "threats" : "scenarios";
  const loader = kind === "threat" ? client.threats : client.scenarios;
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  const catalog = useWorkCatalog(modelId);
  const rows = useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (q.data ?? []).filter((row) => JSON.stringify(row).toLowerCase().includes(query));
  }, [filter, q.data]);
  const selected = rows.find((row) => String(row.id) === selectedId) ?? rows[0];
  const [threatStatus, setThreatStatus] = useState<(typeof THREAT_STATUSES)[number]>("open");
  const [threatTaxonomy, setThreatTaxonomy] = useState<Array<{ scheme: string; key: string }>>([]);
  const [taxonomyPick, setTaxonomyPick] = useState("CWE:CWE-306");
  const [attackQuery, setAttackQuery] = useState("");
  const [scenarioTitle, setScenarioTitle] = useState("");
  const [scenarioDescription, setScenarioDescription] = useState("");
  const [scenarioActor, setScenarioActor] = useState("");
  const [newScenarioThreat, setNewScenarioThreat] = useState("");
  const [newThreatTitle, setNewThreatTitle] = useState("");
  const [newThreatDescription, setNewThreatDescription] = useState("");
  const [newThreatSeverity, setNewThreatSeverity] = useState("medium");
  const [newThreatStride, setNewThreatStride] = useState("");
  const [newScenarioTitle, setNewScenarioTitle] = useState("");
  const [newScenarioActor, setNewScenarioActor] = useState("");
  const taxonomyCatalog = useQuery({
    queryKey: ["taxonomy"],
    queryFn: () => client.taxonomy(),
    enabled: kind === "threat",
  });
  // Seeded from a projection rather than the row object so a list refetch cannot discard edits.
  const threatEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.status ?? ""}|${selected?.taxonomy_json ?? ""}|${JSON.stringify(selected?.taxonomy ?? null)}`,
  );
  useEffect(() => {
    if (kind !== "threat" || !threatEdit) return;
    const next = String(threatEdit.status ?? "open");
    if ((THREAT_STATUSES as readonly string[]).includes(next)) {
      setThreatStatus(next as (typeof THREAT_STATUSES)[number]);
    }
    setThreatTaxonomy(parseTaxonomy(threatEdit));
  }, [kind, threatEdit]);
  const scenarioEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.title ?? ""}|${selected?.description ?? ""}|${selected?.actor ?? ""}`,
  );
  useEffect(() => {
    if (kind !== "scenario" || !scenarioEdit) return;
    setScenarioTitle(String(scenarioEdit.title ?? ""));
    setScenarioDescription(String(scenarioEdit.description ?? ""));
    setScenarioActor(String(scenarioEdit.actor ?? ""));
  }, [kind, scenarioEdit]);
  const patchThreat = useMutation({
    mutationFn: (id: string) =>
      client.patchThreat(id, { status: threatStatus, taxonomy: threatTaxonomy }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      toast("Threat updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const patchScenario = useMutation({
    mutationFn: (id: string) =>
      client.patchScenario(id, {
        title: scenarioTitle.trim(),
        description: scenarioDescription,
        actor: scenarioActor,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      toast("Scenario updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const addScenario = useMutation({
    mutationFn: () =>
      client.createScenario(modelId, {
        threat_id: newScenarioThreat,
        title: newScenarioTitle.trim(),
        actor: newScenarioActor.trim() || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      setNewScenarioTitle("");
      setNewScenarioActor("");
      setSelectedId(String(row.id));
      toast("Scenario added");
    },
    onError: (err: Error) => toast(err.message),
  });
  const addManualThreat = useMutation({
    mutationFn: () =>
      client.createThreat(modelId, {
        title: newThreatTitle.trim(),
        description: newThreatDescription.trim() || undefined,
        severity: newThreatSeverity,
        stride: newThreatStride.trim() || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      setNewThreatTitle("");
      setNewThreatDescription("");
      setNewThreatStride("");
      setSelectedId(String(row.id));
      toast("Threat recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }

  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <input
          className="search"
          style={{ maxWidth: 360 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter"
        />
        {kind === "threat" ? (
          <form
            className="row"
            style={{ margin: "12px 0", flexWrap: "wrap", alignItems: "end" }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!newThreatTitle.trim()) {
                toast("Threat title is required");
                return;
              }
              addManualThreat.mutate();
            }}
          >
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Record a threat the rules did not find</span>
              <input
                aria-label="New threat title"
                value={newThreatTitle}
                onChange={(e) => setNewThreatTitle(e.target.value)}
                placeholder="What can go wrong"
                style={{ minWidth: 240 }}
              />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Severity</span>
              <select
                aria-label="New threat severity"
                value={newThreatSeverity}
                onChange={(e) => setNewThreatSeverity(e.target.value)}
              >
                {CANDIDATE_SEVERITIES.map((item) => (
                  <option key={item} value={item}>
                    {prettyStatus(item)}
                  </option>
                ))}
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">STRIDE</span>
              <input
                aria-label="New threat stride"
                value={newThreatStride}
                onChange={(e) => setNewThreatStride(e.target.value)}
                placeholder="optional"
              />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Description</span>
              <input
                aria-label="New threat description"
                value={newThreatDescription}
                onChange={(e) => setNewThreatDescription(e.target.value)}
                placeholder="optional"
              />
            </label>
            <button className="btn" type="submit" disabled={addManualThreat.isPending}>
              Record threat
            </button>
          </form>
        ) : null}
        {kind === "scenario" ? (
          <form
            className="row"
            style={{ margin: "12px 0", flexWrap: "wrap", alignItems: "end" }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!newScenarioThreat) {
                toast("Choose a threat for the scenario");
                return;
              }
              if (!newScenarioTitle.trim()) {
                toast("Scenario title is required");
                return;
              }
              addScenario.mutate();
            }}
          >
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Threat</span>
              <select
                aria-label="Scenario threat"
                value={newScenarioThreat}
                onChange={(e) => setNewScenarioThreat(e.target.value)}
              >
                <option value="">Select threat</option>
                {catalog.threats.map((row) => (
                  <option key={String(row.id)} value={String(row.id)}>
                    {String(row.title)}
                  </option>
                ))}
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Title</span>
              <input
                aria-label="New scenario title"
                value={newScenarioTitle}
                onChange={(e) => setNewScenarioTitle(e.target.value)}
                placeholder="How the threat happens"
              />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="kicker">Actor</span>
              <input
                aria-label="New scenario actor"
                value={newScenarioActor}
                onChange={(e) => setNewScenarioActor(e.target.value)}
                placeholder="Actor"
              />
            </label>
            <button className="btn" type="submit" disabled={addScenario.isPending}>
              Add scenario
            </button>
          </form>
        ) : null}
        {q.isLoading && <div className="busy">Loading…</div>}
        {!q.isLoading && rows.length === 0 && <div className="empty">{empty}</div>}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>{kind === "threat" ? "Threat" : "Scenario"}</th>
                {kind === "scenario" ? <th>Actor</th> : <th>Severity</th>}
                {kind === "threat" ? <th>STRIDE</th> : null}
                {kind === "threat" ? <th>Status</th> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr
                  key={String(row.id)}
                  data-clickable="true"
                  data-selected={String(row.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(row.id))}
                >
                  <td>{String(row.title ?? row.id)}</td>
                  {kind === "scenario" ? (
                    <td>{String(row.actor ?? "")}</td>
                  ) : (
                    <td>
                      {row.severity ? <span className={`chip chip-${String(row.severity)}`}>{String(row.severity)}</span> : null}
                    </td>
                  )}
                  {kind === "threat" ? <td>{prettyStatus(String(row.stride ?? ""))}</td> : null}
                  {kind === "threat" ? <td>{prettyStatus(String(row.status ?? ""))}</td> : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <WorkInspector
        modelId={modelId}
        kind={kind}
        selected={selected}
        catalog={catalog}
        empty="Select a record to read its evidence and linked work."
        actions={
          kind === "threat" && selected ? (
            <div className="stack" style={{ gap: 10 }}>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Status</span>
                <select
                  aria-label="Threat status"
                  value={threatStatus}
                  onChange={(e) => setThreatStatus(e.target.value as (typeof THREAT_STATUSES)[number])}
                >
                  {THREAT_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {prettyStatus(item)}
                    </option>
                  ))}
                </select>
              </label>
              <div className="stack" style={{ gap: 6 }}>
                <span className="kicker">Taxonomy mappings</span>
                <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                  {threatTaxonomy.length === 0 && <span className="muted">None mapped</span>}
                  {threatTaxonomy.map((m) => (
                    <button
                      key={`${m.scheme}:${m.key}`}
                      type="button"
                      className="chip"
                      title="Remove mapping"
                      onClick={() =>
                        setThreatTaxonomy((rows) =>
                          rows.filter((row) => !(row.scheme === m.scheme && row.key === m.key)),
                        )
                      }
                    >
                      {m.scheme}/{m.key} ×
                    </button>
                  ))}
                </div>
                <div className="row" style={{ gap: 6 }}>
                  <select
                    aria-label="Add taxonomy mapping"
                    value={taxonomyPick}
                    onChange={(e) => setTaxonomyPick(e.target.value)}
                  >
                    {(taxonomyCatalog.data ?? [])
                      .filter((item) => String(item.scheme) !== "ATT&CK")
                      .map((item) => {
                      const scheme = String(item.scheme);
                      const key = String(item.key);
                      return (
                        <option key={`${scheme}:${key}`} value={`${scheme}:${key}`}>
                          {scheme}/{key} — {String(item.name)}
                        </option>
                      );
                    })}
                  </select>
                  <button
                    className="btn"
                    type="button"
                    onClick={() => {
                      const [scheme, ...rest] = taxonomyPick.split(":");
                      const key = rest.join(":");
                      if (!scheme || !key) return;
                      setThreatTaxonomy((rows) =>
                        rows.some((row) => row.scheme === scheme && row.key === key)
                          ? rows
                          : [...rows, { scheme, key }],
                      );
                    }}
                  >
                    Add
                  </button>
                </div>
                <div className="stack" style={{ gap: 6 }}>
                  <input
                    className="search"
                    aria-label="ATT&CK technique"
                    value={attackQuery}
                    onChange={(e) => setAttackQuery(e.target.value)}
                    placeholder="Find ATT&CK technique"
                  />
                  {filterAttackTechniques(
                    (taxonomyCatalog.data ?? [])
                      .filter((item) => String(item.scheme) === "ATT&CK")
                      .map((item) => ({
                        key: String(item.key ?? ""),
                        name: String(item.name ?? ""),
                        item_kind:
                          item.item_kind == null ? null : String(item.item_kind),
                      })),
                    attackQuery,
                  )
                    .slice(0, 20)
                    .map((item) => {
                      const key = String(item.key);
                      return (
                        <button
                          key={key}
                          type="button"
                          className="btn"
                          onClick={() => {
                            setThreatTaxonomy((rows) =>
                              rows.some((row) => row.scheme === "ATT&CK" && row.key === key)
                                ? rows
                                : [...rows, { scheme: "ATT&CK", key }],
                            );
                            setAttackQuery("");
                          }}
                        >
                          {key} — {String(item.name)}
                        </button>
                      );
                    })}
                </div>
              </div>
              <button
                className="btn btn-primary"
                type="button"
                disabled={patchThreat.isPending}
                onClick={() => patchThreat.mutate(String(selected.id))}
              >
                Save threat
              </button>
            </div>
          ) : kind === "scenario" && selected ? (
            <form
              className="stack"
              style={{ gap: 10 }}
              onSubmit={(e) => {
                e.preventDefault();
                if (!scenarioTitle.trim()) {
                  toast("Scenario title is required");
                  return;
                }
                patchScenario.mutate(String(selected.id));
              }}
            >
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Title</span>
                <input
                  className="search"
                  aria-label="Scenario title"
                  value={scenarioTitle}
                  onChange={(e) => setScenarioTitle(e.target.value)}
                />
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Actor</span>
                <input
                  className="search"
                  aria-label="Scenario actor"
                  value={scenarioActor}
                  onChange={(e) => setScenarioActor(e.target.value)}
                />
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Description</span>
                <textarea
                  aria-label="Scenario description"
                  value={scenarioDescription}
                  onChange={(e) => setScenarioDescription(e.target.value)}
                  rows={4}
                />
              </label>
              <button className="btn btn-primary" type="submit" disabled={patchScenario.isPending}>
                Save scenario
              </button>
            </form>
          ) : null
        }
      />
    </div>
  );
}

function Findings({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const q = useQuery({ queryKey: ["findings", modelId], queryFn: () => client.findings(modelId) });
  const catalog = useWorkCatalog(modelId);
  const rows = q.data ?? [];
  const selected = rows.find((row) => String(row.id) === selectedId) ?? rows[0];
  const [status, setStatus] = useState<(typeof FINDING_STATUSES)[number]>("open");
  const findingEdit = useRecordSnapshot(selected, `${selected?.id ?? ""}|${selected?.status ?? ""}`);
  useEffect(() => {
    if (!findingEdit) return;
    const next = String(findingEdit.status ?? "open");
    if ((FINDING_STATUSES as readonly string[]).includes(next)) {
      setStatus(next as (typeof FINDING_STATUSES)[number]);
    }
  }, [findingEdit]);
  const patch = useMutation({
    mutationFn: (id: string) => client.patchFinding(id, { status }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Finding status updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const importSarif = useMutation({
    mutationFn: (content: string) => client.importSarif(modelId, content),
    onSuccess: (body) => {
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["findings-inbox"] });
      toast(
        `Imported ${body.imported} SARIF finding${body.imported === 1 ? "" : "s"} (${body.skipped} skipped, ${body.unmatched} unmatched)`,
      );
    },
    onError: (err: Error) => toast(err.message),
  });
  const pickSarifFile = () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".sarif,.json,application/json,application/sarif+json";
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return;
      void file.text().then(
        (content) => importSarif.mutate(content),
        (err: Error) => toast(err.message),
      );
    };
    input.click();
  };
  const exportSarif = useMutation({
    mutationFn: () => client.exportFindingsSarif(modelId),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const openRemediation = useMutation({
    mutationFn: (finding: Record<string, unknown>) =>
      client.createRemediation(modelId, {
        finding_id: String(finding.id),
        title: `Remediate ${String(finding.title)}`,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      setSelectedId(String(row.id));
      useUi.getState().setTab("remediation");
      toast("Remediation task opened");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        {q.isLoading && <div className="busy">Loading findings…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">Findings come from accepted threats or SARIF import.</div>
        )}
        <div className="row" style={{ marginBottom: 10 }}>
          <button className="btn" type="button" disabled={importSarif.isPending} onClick={pickSarifFile}>
            Import SARIF
          </button>
          <button
            className="btn"
            type="button"
            disabled={exportSarif.isPending || rows.length === 0}
            onClick={() => exportSarif.mutate()}
            aria-label="Export findings as SARIF"
          >
            {exportSarif.isPending ? "Exporting…" : "Export SARIF"}
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr
                  key={String(row.id)}
                  data-clickable="true"
                  data-selected={String(row.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(row.id))}
                >
                  <td>{String(row.title)}</td>
                  <td>
                    {row.severity ? <span className={`chip chip-${String(row.severity)}`}>{String(row.severity)}</span> : null}
                  </td>
                  <td>{prettyStatus(String(row.status))}</td>
                  <td>{prettyStatus(String(row.source ?? ""))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <WorkInspector
        modelId={modelId}
        kind="finding"
        selected={selected}
        catalog={catalog}
        empty="Select a finding to update its lifecycle status."
        actions={
          selected ? (
            <div className="stack" style={{ gap: 10 }}>
              <p className="kicker">
                Source {prettyStatus(String(selected.source ?? ""))}
                {selected.fingerprint ? ` · ${String(selected.fingerprint).slice(0, 12)}` : ""}
              </p>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Status</span>
                <select
                  aria-label="Finding status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as (typeof FINDING_STATUSES)[number])}
                >
                  {FINDING_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {prettyStatus(item)}
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="btn btn-primary"
                type="button"
                disabled={patch.isPending}
                onClick={() => patch.mutate(String(selected.id))}
              >
                Save finding status
              </button>
              <button
                className="btn"
                type="button"
                disabled={openRemediation.isPending}
                onClick={() => openRemediation.mutate(selected)}
              >
                Open remediation task
              </button>
            </div>
          ) : null
        }
      />
    </div>
  );
}

function AnalysisPolicyPanel({
  modelId,
  model,
}: {
  modelId: string;
  model: Record<string, unknown> | undefined;
}) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const policy = parseAnalysisPolicy(model?.analysis_policy ?? model?.analysis_policy_json);
  const save = useMutation({
    mutationFn: (next: AnalysisPolicy) => client.putAnalysisPolicy(modelId, next),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      void qc.invalidateQueries({ queryKey: ["runs", modelId] });
      toast("Analysis policy saved");
    },
    onError: (err: Error) => toast(err.message),
  });
  const update = (patch: Partial<AnalysisPolicy>) => {
    save.mutate({ ...policy, ...patch });
  };
  return (
    <div className="analysis-policy" id="analysis-policy">
      <p className="kicker">
        Automatic Analyze uses the same rule packs as the Analyze button; it does not wait in the browser.
      </p>
      <div className="policy-row">
        <label className="check">
          <input
            type="checkbox"
            checked={policy.on_save}
            disabled={save.isPending}
            onChange={(event) => update({ on_save: event.target.checked })}
          />
          Analyze on save
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={policy.on_publish}
            disabled={save.isPending}
            onChange={(event) => update({ on_publish: event.target.checked })}
          />
          Analyze on publish
        </label>
        <label className="field">
          <span>Schedule</span>
          <select
            value={scheduleSelectValue(policy.schedule_hours)}
            disabled={save.isPending}
            aria-label="Analysis schedule"
            onChange={(event) => update({ schedule_hours: parseScheduleSelect(event.target.value) })}
          >
            {scheduleOptions(policy.schedule_hours).map((option) => (
              <option key={option.label} value={scheduleSelectValue(option.hours)}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
      </div>
    </div>
  );
}

function LatestAnalysisResults({ modelId }: { modelId: string }) {
  const runs = useQuery({ queryKey: ["runs", modelId], queryFn: () => client.runs(modelId) });
  const latestId = String(runs.data?.[0]?.id ?? "");
  const results = useQuery({
    queryKey: ["analysis-results", latestId],
    queryFn: () => client.analysisResults(latestId),
    enabled: latestId.length > 0,
  });
  if (!latestId) return null;
  const rows = results.data ?? [];
  return (
    <section>
      <h3>Latest run results</h3>
      {results.isLoading && <div className="busy">Loading…</div>}
      {!results.isLoading && rows.length === 0 && <div className="empty">This run recorded no rule hits.</div>}
      <ul>
        {rows.map((row) => (
          <li key={String(row.id)}>
            {String(row.disposition) === "skipped_exception" ? "Skipped by exception" : "Recorded"}
            {" · "}
            {String(row.rule_id)}
            {" — "}
            {String(row.title)}
          </li>
        ))}
      </ul>
    </section>
  );
}

function RecordTable({
  modelId,
  queryKey,
  loader,
  empty,
  header,
}: {
  modelId: string;
  queryKey: string;
  loader: (id: string) => Promise<Array<Record<string, unknown>>>;
  empty: string;
  header?: ReactNode;
}) {
  const [filter, setFilter] = useState("");
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const catalog = { threats: threats.data ?? [] };
  const rows = useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (q.data ?? []).filter((row) => JSON.stringify(row).toLowerCase().includes(query));
  }, [filter, q.data]);
  if (q.isError) {
    return (
      <div className="page">
        {header}
        <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />
      </div>
    );
  }
  return (
    <div className="page">
      {header}
      <input className="search" style={{ maxWidth: 360 }} value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter" />
      {q.isLoading && <div className="busy">Loading…</div>}
      {!q.isLoading && rows.length === 0 && <div className="empty">{empty}</div>}
      <table className="table">
        <thead>
          <tr>
            <th>Title</th>
            <th>Severity / score</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const focusIds = affectedIdsForRecord(row, catalog);
            return (
            <tr key={String(row.id)}>
              <td>{String(row.title ?? row.control_id ?? row.id)}</td>
              <td>{String(row.severity ?? row.final_score ?? "")}</td>
              <td>{prettyStatus(String(row.status ?? ""))}</td>
              <td>
                {focusIds.length > 0 ? (
                  <button
                    className="btn"
                    onClick={() => {
                      setFocusIds(focusIds);
                      setTab("canvas");
                    }}
                  >
                    Show on canvas
                  </button>
                ) : null}
              </td>
            </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Risks({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const q = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const riskModels = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const coverage = useQuery({
    queryKey: ["treatment-coverage", modelId],
    queryFn: () => client.treatmentCoverage(modelId),
  });
  const coverageFor = (riskId: string) =>
    (coverage.data?.risks ?? []).find((row) => row.risk_id === riskId);
  const catalog = useWorkCatalog(modelId);
  const rows = q.data ?? [];
  const selected = rows.find((row) => String(row.id) === selectedId) ?? rows[0];
  const axes = useMemo(() => parseRiskAxes(riskModels.data), [riskModels.data]);
  const [strategy, setStrategy] = useState<(typeof RISK_TREAT_STRATEGIES)[number]>("mitigate");
  const [status, setStatus] = useState<(typeof RISK_STATUSES)[number]>("open");
  const [treatNotes, setTreatNotes] = useState("");
  const [statusNotes, setStatusNotes] = useState("");
  const [likelihood, setLikelihood] = useState(2);
  const [impact, setImpact] = useState(2);
  const [overrideReason, setOverrideReason] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newLikelihood, setNewLikelihood] = useState(2);
  const [newImpact, setNewImpact] = useState(2);
  const [newScenario, setNewScenario] = useState("");
  const riskEdit = useRecordSnapshot(selected, `${selected?.id ?? ""}|${selected?.status ?? ""}`);
  useEffect(() => {
    if (!riskEdit) return;
    const next = String(riskEdit.status ?? "open");
    if ((RISK_STATUSES as readonly string[]).includes(next)) {
      setStatus(next as (typeof RISK_STATUSES)[number]);
    }
  }, [riskEdit]);
  useEffect(() => {
    setLikelihood((prev) => (axes.likelihood.includes(prev) ? prev : (axes.likelihood[0] ?? 1)));
    setImpact((prev) => (axes.impact.includes(prev) ? prev : (axes.impact[0] ?? 1)));
    setNewLikelihood((prev) => (axes.likelihood.includes(prev) ? prev : (axes.likelihood[0] ?? 1)));
    setNewImpact((prev) => (axes.impact.includes(prev) ? prev : (axes.impact[0] ?? 1)));
  }, [axes.likelihood, axes.impact]);
  const treat = useMutation({
    mutationFn: ({
      id,
      strategy,
      notes,
    }: {
      id: string;
      strategy: string;
      notes?: string;
    }) => client.treatRisk(id, { strategy, notes }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["risk-treatments", selected?.id] });
      setTreatNotes("");
      toast("Treatment recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const patchStatus = useMutation({
    mutationFn: (id: string) =>
      client.patchRiskStatus(id, { status, notes: statusNotes.trim() || undefined }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["risk-treatments", selected?.id] });
      setStatusNotes("");
      toast("Risk status updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const treatments = useQuery({
    queryKey: ["risk-treatments", selected?.id],
    queryFn: () => client.riskTreatments(String(selected?.id)),
    enabled: Boolean(selected?.id),
  });
  const create = useMutation({
    mutationFn: () =>
      client.createRisk(modelId, {
        title: newTitle.trim(),
        likelihood: newLikelihood,
        impact: newImpact,
        scenario_id: newScenario || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      setNewTitle("");
      setNewScenario("");
      setSelectedId(String(row.id));
      toast("Risk recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const override = useMutation({
    mutationFn: (id: string) =>
      client.overrideRisk(id, {
        likelihood,
        impact,
        reason: overrideReason.trim(),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      setOverrideReason("");
      toast("Risk override saved; original score kept");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <RiskMatrix items={rows} axes={axes} label={axes.label} />
        <form
          className="row"
          style={{ margin: "12px 0", flexWrap: "wrap", alignItems: "end" }}
          onSubmit={(e) => {
            e.preventDefault();
            if (!newTitle.trim()) {
              toast("Risk title is required");
              return;
            }
            create.mutate();
          }}
        >
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Title</span>
            <input
              aria-label="Risk title"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Residual risk"
            />
          </label>
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Likelihood</span>
            <select
              aria-label="Risk likelihood"
              value={newLikelihood}
              onChange={(e) => setNewLikelihood(Number(e.target.value))}
            >
              {axes.likelihood.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </select>
          </label>
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Impact</span>
            <select
              aria-label="Risk impact"
              value={newImpact}
              onChange={(e) => setNewImpact(Number(e.target.value))}
            >
              {axes.impact.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </select>
          </label>
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Scenario</span>
            <select
              aria-label="Risk scenario"
              value={newScenario}
              onChange={(e) => setNewScenario(e.target.value)}
            >
              <option value="">None</option>
              {catalog.scenarios.map((row) => (
                <option key={String(row.id)} value={String(row.id)}>
                  {String(row.title)}
                </option>
              ))}
            </select>
          </label>
          <button className="btn" type="submit" disabled={create.isPending}>
            Record risk
          </button>
        </form>
        {q.isLoading && <div className="busy">Loading risks…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">No risks yet. Accept a candidate or record a scored risk.</div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Risk</th>
                <th>Scenario</th>
                <th>Calculated</th>
                <th>Final</th>
                <th>Status</th>
                <th>Controls</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={String(r.id)}
                  data-clickable="true"
                  data-selected={String(r.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(r.id))}
                >
                  <td>{String(r.title)}</td>
                  <td>
                    {(() => {
                      const label = scenarioTitleForRisk(r, catalog.scenarios);
                      if (label === null) return "—";
                      if (label === "missing") return "Missing";
                      return label;
                    })()}
                  </td>
                  <td>{String(r.calculated_score)}</td>
                  <td>{String(r.final_score)}</td>
                  <td>{prettyStatus(String(r.status))}</td>
                  <td>
                    {(() => {
                      const row = coverageFor(String(r.id));
                      if (!row) return "—";
                      if (row.mitigating_controls === 0) {
                        return row.unsupported_mitigation ? (
                          <span className="chip chip-high">none — mitigation unbacked</span>
                        ) : (
                          <span className="kicker">none</span>
                        );
                      }
                      return (
                        <span>
                          {row.mitigating_controls}
                          {row.verified_controls > 0 ? ` (${row.verified_controls} verified)` : ""}
                        </span>
                      );
                    })()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <WorkInspector
        modelId={modelId}
        kind="risk"
        selected={selected}
        catalog={catalog}
        empty="Select a risk to treat it and jump to the parent threat."
        actions={
          selected ? (
            <div className="stack" style={{ gap: 10 }}>
              <p className="kicker">
                {(() => {
                  const row = coverageFor(String(selected.id));
                  if (!row) return "Mitigating controls are not loaded yet.";
                  if (row.mitigating_controls === 0) {
                    return row.unsupported_mitigation
                      ? "Mitigation claimed, but no control is attached to the parent threat, so nothing implements it."
                      : "No control is attached to the parent threat.";
                  }
                  return `${row.mitigating_controls} control(s) on the parent threat, ${row.verified_controls} verified.`;
                })()}
              </p>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Treatment strategy</span>
                <select
                  aria-label="Treatment strategy"
                  value={strategy}
                  onChange={(e) => setStrategy(e.target.value as (typeof RISK_TREAT_STRATEGIES)[number])}
                >
                  {RISK_TREAT_STRATEGIES.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Treatment notes</span>
                <textarea
                  aria-label="Treatment notes"
                  rows={2}
                  value={treatNotes}
                  onChange={(e) => setTreatNotes(e.target.value)}
                  placeholder="What compensating control or decision applies"
                />
              </label>
              <button
                className="btn btn-primary"
                type="button"
                disabled={treat.isPending}
                onClick={() =>
                  treat.mutate({
                    id: String(selected.id),
                    strategy,
                    notes: treatNotes.trim() || undefined,
                  })
                }
              >
                Record treatment
              </button>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Lifecycle status</span>
                <select
                  aria-label="Risk status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as (typeof RISK_STATUSES)[number])}
                >
                  {RISK_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {prettyStatus(item)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Status notes</span>
                <textarea
                  aria-label="Risk status notes"
                  rows={2}
                  value={statusNotes}
                  onChange={(e) => setStatusNotes(e.target.value)}
                  placeholder="Why this status now"
                />
              </label>
              <button
                className="btn"
                type="button"
                disabled={patchStatus.isPending}
                onClick={() => patchStatus.mutate(String(selected.id))}
              >
                Save risk status
              </button>
              {treatments.data && treatments.data.length > 0 ? (
                <ol className="kicker" style={{ margin: 0, paddingLeft: 18 }}>
                  {treatments.data.map((row) => (
                    <li key={String(row.id)}>
                      {prettyStatus(String(row.status))}
                      {row.strategy ? ` · ${String(row.strategy)}` : ""}
                      {row.notes ? ` — ${String(row.notes)}` : ""}
                    </li>
                  ))}
                </ol>
              ) : null}
              <hr style={{ border: 0, borderTop: "1px solid var(--line)", margin: "4px 0" }} />
              <p className="kicker">Override uses {axes.label}</p>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <label className="stack" style={{ gap: 4 }}>
                  <span className="kicker">Likelihood</span>
                  <select
                    aria-label="Override likelihood"
                    value={likelihood}
                    onChange={(e) => setLikelihood(Number(e.target.value))}
                  >
                    {axes.likelihood.map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="stack" style={{ gap: 4 }}>
                  <span className="kicker">Impact</span>
                  <select
                    aria-label="Override impact"
                    value={impact}
                    onChange={(e) => setImpact(Number(e.target.value))}
                  >
                    {axes.impact.map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Override reason</span>
                <textarea
                  aria-label="Override reason"
                  rows={2}
                  value={overrideReason}
                  onChange={(e) => setOverrideReason(e.target.value)}
                  placeholder="Required — cite the compensating control or evidence"
                />
              </label>
              <button
                className="btn"
                type="button"
                disabled={override.isPending || !riskOverrideValid(likelihood, impact, overrideReason)}
                onClick={() => {
                  if (!riskOverrideValid(likelihood, impact, overrideReason)) {
                    toast("Override needs likelihood, impact, and a reason");
                    return;
                  }
                  override.mutate(String(selected.id));
                }}
              >
                Save override
              </button>
            </div>
          ) : null
        }
      />
    </div>
  );
}

function Controls({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const q = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const catalogList = useQuery({ queryKey: ["control-catalog"], queryFn: client.controlCatalog });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const catalog = useWorkCatalog(modelId);
  const rows = q.data ?? [];
  const selected = rows.find((row) => String(row.id) === selectedId) ?? rows[0];
  const selectedCatalog = (catalogList.data ?? []).find(
    (row) => String(row.control_id) === String(selected?.control_id),
  );
  const [result, setResult] = useState<(typeof CONTROL_VERIFY_RESULTS)[number]>("pass");
  const [status, setStatus] = useState<(typeof CONTROL_STATUSES)[number]>("not_implemented");
  const [owner, setOwner] = useState("");
  const [notes, setNotes] = useState("");
  const [newControlId, setNewControlId] = useState("");
  const [linkThreatId, setLinkThreatId] = useState("");
  const [extraThreatId, setExtraThreatId] = useState("");
  const [createNotes, setCreateNotes] = useState("");
  const controlEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.status ?? ""}|${selected?.owner ?? ""}`,
  );
  useEffect(() => {
    if (!controlEdit) return;
    const next = String(controlEdit.status ?? "not_implemented");
    if ((CONTROL_STATUSES as readonly string[]).includes(next)) {
      setStatus(next as (typeof CONTROL_STATUSES)[number]);
    }
    setOwner(String(controlEdit.owner ?? ""));
  }, [controlEdit]);
  const linkedThreats = useQuery({
    queryKey: ["control-threats", selected?.id],
    queryFn: () => client.controlThreats(String(selected?.id)),
    enabled: Boolean(selected?.id),
  });
  const verifications = useQuery({
    queryKey: ["control-verifications", selected?.id],
    queryFn: () => client.controlVerifications(String(selected?.id)),
    enabled: Boolean(selected?.id),
  });
  const evidence = useQuery({
    queryKey: ["evidence", modelId],
    queryFn: () => client.evidence(modelId),
  });
  const evidenceRequired = String(selectedCatalog?.evidence_requirements ?? "").trim().length > 0;
  const evidenceLinked = (evidence.data ?? []).some(
    (row) => String(row.related_type ?? "") === "control" && String(row.related_id ?? "") === String(selected?.id),
  );
  const passBlocked = result === "pass" && evidenceRequired && !evidenceLinked;
  const verify = useMutation({
    mutationFn: (id: string) =>
      client.verifyControl(id, {
        result,
        notes: notes.trim() || undefined,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["control-verifications", selected?.id] });
      setNotes("");
      toast(result === "pass" ? "Control verified" : `Control marked ${result}`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const patchControl = useMutation({
    mutationFn: (id: string) =>
      client.patchControl(id, {
        status,
        owner: owner.trim() || "",
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      toast("Control implementation updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  const linkThreat = useMutation({
    mutationFn: (id: string) => client.linkControlThreat(id, extraThreatId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["control-threats", selected?.id] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      setExtraThreatId("");
      toast("Threat linked to control");
    },
    onError: (err: Error) => toast(err.message),
  });
  const create = useMutation({
    mutationFn: () =>
      client.createControl(modelId, {
        control_id: newControlId,
        threat_id: linkThreatId.trim() || undefined,
        notes: createNotes.trim() || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      setSelectedId(String(row.id));
      setCreateNotes("");
      toast("Control implementation added");
    },
    onError: (err: Error) => toast(err.message),
  });
  useEffect(() => {
    const first = catalogList.data?.[0];
    if (!newControlId && first) setNewControlId(String(first.control_id));
  }, [catalogList.data, newControlId]);
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap", alignItems: "end" }}>
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Catalog control</span>
            <select
              aria-label="Catalog control"
              value={newControlId}
              onChange={(e) => setNewControlId(e.target.value)}
              style={{ minWidth: 200 }}
            >
              {(catalogList.data ?? []).map((c) => (
                <option key={String(c.control_id)} value={String(c.control_id)}>
                  {String(c.name ?? c.control_id)}
                </option>
              ))}
            </select>
          </label>
          <label className="stack" style={{ gap: 4 }}>
            <span className="kicker">Link threat (optional)</span>
            <select
              aria-label="Link threat"
              value={linkThreatId}
              onChange={(e) => setLinkThreatId(e.target.value)}
              style={{ minWidth: 180 }}
            >
              <option value="">None</option>
              {(threats.data ?? []).map((t) => (
                <option key={String(t.id)} value={String(t.id)}>
                  {String(t.title)}
                </option>
              ))}
            </select>
          </label>
          <input
            className="search"
            style={{ maxWidth: 220 }}
            aria-label="Control notes"
            value={createNotes}
            onChange={(e) => setCreateNotes(e.target.value)}
            placeholder="Optional notes"
          />
          <button
            className="btn btn-primary"
            type="button"
            disabled={!newControlId || create.isPending}
            onClick={() => create.mutate()}
          >
            Add control
          </button>
        </div>
        {q.isLoading && <div className="busy">Loading controls…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">
            No control implementations yet. Add one from the catalog, or accept a candidate that recommends controls.
          </div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Control</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr
                  key={String(c.id)}
                  data-clickable="true"
                  data-selected={String(c.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(c.id))}
                >
                  <td className="mono">{String(c.control_id)}</td>
                  <td>{prettyStatus(String(c.status))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <WorkInspector
        modelId={modelId}
        kind="control"
        selected={selected}
        catalog={catalog}
        empty="Select a control to verify it against the parent threat."
        actions={
          selected ? (
            <div className="stack" style={{ gap: 10 }}>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Implementation status</span>
                <select
                  aria-label="Control status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as (typeof CONTROL_STATUSES)[number])}
                >
                  {CONTROL_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {prettyStatus(item)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Owner</span>
                <input
                  aria-label="Control owner"
                  value={owner}
                  onChange={(e) => setOwner(e.target.value)}
                  placeholder="Team or person"
                />
              </label>
              {selectedCatalog ? (
                <div className="stack" style={{ gap: 8 }}>
                  {String(selectedCatalog.objective ?? "").trim() ? (
                    <div className="stack" style={{ gap: 4 }}>
                      <span className="kicker">Objective</span>
                      <p className="kicker" style={{ margin: 0 }}>
                        {String(selectedCatalog.objective)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.implementation_guidance ?? "").trim() ? (
                    <div className="stack" style={{ gap: 4 }}>
                      <span className="kicker">Implementation guidance</span>
                      <p className="kicker" style={{ margin: 0 }}>
                        {String(selectedCatalog.implementation_guidance)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.verification_procedure ?? "").trim() ? (
                    <div className="stack" style={{ gap: 4 }}>
                      <span className="kicker">Verification procedure</span>
                      <p className="kicker" style={{ margin: 0 }}>
                        {String(selectedCatalog.verification_procedure)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.evidence_requirements ?? "").trim() ? (
                    <div className="stack" style={{ gap: 4 }}>
                      <span className="kicker">Evidence required</span>
                      <p className="kicker" style={{ margin: 0 }}>
                        {String(selectedCatalog.evidence_requirements)}
                      </p>
                    </div>
                  ) : null}
                </div>
              ) : null}
              <button
                className="btn"
                type="button"
                disabled={patchControl.isPending}
                onClick={() => patchControl.mutate(String(selected.id))}
              >
                Save control
              </button>
              {(linkedThreats.data ?? []).length > 0 ? (
                <p className="kicker">
                  Linked threats: {(linkedThreats.data ?? []).map((row) => String(row.title ?? row.id)).join(", ")}
                </p>
              ) : null}
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Link another threat</span>
                <select
                  aria-label="Link another threat"
                  value={extraThreatId}
                  onChange={(e) => setExtraThreatId(e.target.value)}
                >
                  <option value="">Select threat</option>
                  {(threats.data ?? []).map((t) => (
                    <option key={String(t.id)} value={String(t.id)}>
                      {String(t.title)}
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="btn"
                type="button"
                disabled={!extraThreatId || linkThreat.isPending}
                onClick={() => linkThreat.mutate(String(selected.id))}
              >
                Link threat
              </button>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Verification result</span>
                <select
                  aria-label="Verification result"
                  value={result}
                  onChange={(e) => setResult(e.target.value as (typeof CONTROL_VERIFY_RESULTS)[number])}
                >
                  {CONTROL_VERIFY_RESULTS.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Verification notes</span>
                <textarea
                  aria-label="Verification notes"
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Cite what you checked — do not invent evidence"
                />
              </label>
              {passBlocked ? (
                <p className="kicker">Pass requires evidence linked to this control.</p>
              ) : null}
              <button
                className="btn btn-primary"
                type="button"
                disabled={verify.isPending || passBlocked}
                onClick={() => verify.mutate(String(selected.id))}
              >
                Record verification
              </button>
              {verifications.data && verifications.data.length > 0 ? (
                <div className="stack" style={{ gap: 4 }}>
                  <span className="kicker">Verification history</span>
                  <ol className="kicker" style={{ margin: 0, paddingLeft: 18 }}>
                    {verifications.data.map((row) => (
                      <li key={String(row.id)}>
                        {prettyStatus(String(row.result))}
                        {row.notes ? ` — ${String(row.notes)}` : ""}
                        {row.created_at ? ` · ${String(row.created_at)}` : ""}
                      </li>
                    ))}
                  </ol>
                </div>
              ) : null}
            </div>
          ) : null
        }
      />
    </div>
  );
}

function Reports({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const [kind, setKind] = useState("technical");
  const [format, setFormat] = useState<"markdown" | "html">("markdown");
  const [opened, setOpened] = useState<Record<string, string> | null>(null);
  const toast = useUi((s) => s.toast);
  const listed = useQuery({ queryKey: ["reports", modelId], queryFn: () => client.reports(modelId) });
  const report = useMutation({
    mutationFn: () => client.report(modelId, kind, format),
    onSuccess: (data) => {
      setOpened(data);
      void qc.invalidateQueries({ queryKey: ["reports", modelId] });
      toast("Report generated");
      const body = String(data.body ?? "");
      const ext = String(data.format ?? format) === "html" ? "html" : "md";
      if (body) downloadText(`${kind}-report.${ext}`, body, ext === "html" ? "text/html" : "text/markdown");
    },
    onError: (err: Error) => toast(err.message),
  });
  const reopen = useMutation({
    mutationFn: (id: string) => client.storedReport(id),
    onSuccess: (data) => setOpened(data),
    onError: (err: Error) => toast(err.message),
  });
  const downloadPdf = useMutation({
    mutationFn: (id: string) => client.reportPdf(id),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message),
  });
  const preview = opened;
  const previewFormat = String(preview?.format ?? format);
  const previewBody = String(preview?.body ?? "");
  const previewKind = String(preview?.kind ?? kind);
  const downloadOpened = () => {
    if (!previewBody) return;
    const ext = previewFormat === "html" ? "html" : "md";
    downloadText(
      `${previewKind}-report.${ext}`,
      previewBody,
      ext === "html" ? "text/html" : "text/markdown",
    );
  };
  return (
    <div className="page">
      <div className="row">
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Report kind" style={{ width: 200 }}>
          <option value="technical">Technical report</option>
          <option value="executive">Executive report</option>
        </select>
        <select
          value={format}
          onChange={(e) => setFormat(e.target.value as "markdown" | "html")}
          aria-label="Report format"
          style={{ width: 140 }}
        >
          <option value="markdown">Markdown</option>
          <option value="html">HTML</option>
        </select>
        <button className="btn btn-primary" onClick={() => report.mutate()} disabled={report.isPending}>
          Generate report
        </button>
        {previewBody ? (
          <button className="btn" type="button" onClick={downloadOpened} aria-label="Download opened report">
            Download opened report
          </button>
        ) : null}
        {previewBody && preview?.id ? (
          <button
            className="btn"
            type="button"
            disabled={downloadPdf.isPending}
            onClick={() => downloadPdf.mutate(String(preview.id))}
            aria-label="Download opened report as PDF"
          >
            {downloadPdf.isPending ? "Rendering PDF…" : "Download PDF"}
          </button>
        ) : null}
      </div>
      {previewBody && previewFormat === "html" ? (
        <iframe className="report-frame" title="Generated report" sandbox="" srcDoc={previewBody} />
      ) : null}
      {previewBody && previewFormat !== "html" ? <div className="pre">{previewBody}</div> : null}
      {(listed.data ?? []).length > 0 && (
        <table className="table">
          <thead>
            <tr>
              <th>Kind</th>
              <th>Format</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {(listed.data ?? []).map((r) => (
              <tr key={String(r.id)}>
                <td>{String(r.kind ?? r.id)}</td>
                <td>{String(r.format ?? "markdown")}</td>
                <td className="mono">{String(r.created_at ?? "")}</td>
                <td>
                  <button
                    className="btn"
                    type="button"
                    aria-label={`Open stored report ${String(r.id)}`}
                    disabled={reopen.isPending}
                    onClick={() => reopen.mutate(String(r.id))}
                  >
                    Open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!previewBody && (listed.data ?? []).length === 0 && (
        <div className="empty">Reports bind to the current model revision and latest analysis run.</div>
      )}
    </div>
  );
}

function Activity({ modelId, user }: { modelId: string; user: AuthUser }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const [body, setBody] = useState("");
  const [relatedType, setRelatedType] = useState("");
  const [relatedId, setRelatedId] = useState("");
  const activity = useQuery({
    queryKey: ["activity", modelId],
    queryFn: () => client.activity(modelId),
  });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({
    queryKey: ["scenarios", modelId],
    queryFn: () => client.scenarios(modelId),
  });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const findings = useQuery({
    queryKey: ["findings", modelId],
    queryFn: () => client.findings(modelId),
  });
  const candidates = useQuery({
    queryKey: ["candidates", modelId],
    queryFn: () => client.candidates(modelId),
  });
  const remediations = useQuery({
    queryKey: ["remediation", modelId],
    queryFn: () => client.remediation(modelId),
  });
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`comment-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, activity.data]);
  const relatedOptions = useMemo(() => {
    if (relatedType === "threat") {
      return (threats.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "scenario") {
      return (scenarios.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "risk") {
      return (risks.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "control") {
      return (controls.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.control_id ?? row.title ?? row.id),
      }));
    }
    if (relatedType === "finding") {
      return (findings.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "candidate") {
      return (candidates.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "remediation") {
      return (remediations.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    return [];
  }, [
    relatedType,
    threats.data,
    scenarios.data,
    risks.data,
    controls.data,
    findings.data,
    candidates.data,
    remediations.data,
  ]);
  const post = useMutation({
    mutationFn: () =>
      client.createComment(modelId, {
        body,
        related_type: relatedType || undefined,
        related_id: relatedId.trim() || undefined,
      }),
    onSuccess: () => {
      setBody("");
      setRelatedId("");
      void qc.invalidateQueries({ queryKey: ["activity", modelId] });
      void qc.invalidateQueries({ queryKey: ["comments", modelId] });
      toast("Comment posted");
    },
    onError: (err: Error) => toast(err.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteComment(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["activity", modelId] });
      toast("Comment deleted");
    },
    onError: (err: Error) => toast(err.message),
  });
  return (
    <div className="page">
      <h2 className="display" style={{ fontSize: 22 }}>
        Activity
      </h2>
      <p className="kicker">
        Async comments and model-scoped audit events. This is not real-time collaborative editing. A
        comment may point at a threat, scenario, risk, control, finding, candidate, or remediation
        that already exists on the model.
      </p>
      <form
        className="stack"
        style={{ gap: 8, maxWidth: 640 }}
        onSubmit={(e) => {
          e.preventDefault();
          post.mutate();
        }}
      >
        <label className="field">
          <span>New comment</span>
          <textarea
            rows={3}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            placeholder="Leave a note for reviewers…"
            required
          />
        </label>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "end" }}>
          <label className="field" style={{ minWidth: 140 }}>
            <span>Related</span>
            <select
              value={relatedType}
              onChange={(e) => {
                setRelatedType(e.target.value);
                setRelatedId("");
              }}
              aria-label="Comment related type"
            >
              <option value="">None</option>
              <option value="threat">Threat</option>
              <option value="scenario">Scenario</option>
              <option value="risk">Risk</option>
              <option value="control">Control</option>
              <option value="finding">Finding</option>
              <option value="candidate">Candidate</option>
              <option value="remediation">Remediation</option>
            </select>
          </label>
          {relatedType ? (
            <label className="field" style={{ minWidth: 180 }}>
              <span>Record</span>
              <select
                value={relatedId}
                onChange={(e) => setRelatedId(e.target.value)}
                aria-label="Comment related record"
                required
              >
                <option value="">Select…</option>
                {relatedOptions.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
        </div>
        <button
          className="btn btn-primary"
          type="submit"
          disabled={post.isPending || !body.trim() || (Boolean(relatedType) && !relatedId.trim())}
        >
          Post comment
        </button>
      </form>
      {activity.isError && (
        <QueryError
          message={(activity.error as Error).message}
          onRetry={() => void activity.refetch()}
        />
      )}
      {activity.isLoading && <div className="busy">Loading activity…</div>}
      {!activity.isLoading && (activity.data ?? []).length === 0 && (
        <div className="empty">No comments or model activity yet.</div>
      )}
      <div className="stack" style={{ gap: 10, marginTop: 12 }}>
        {(activity.data ?? []).map((item) => {
          const kind = String(item.kind);
          const id = String(item.id);
          const canDelete =
            kind === "comment" &&
            (String(item.author_id ?? "") === user.id ||
              user.role === "owner" ||
              user.role === "admin");
          return (
            <article
              key={`${kind}-${id}`}
              id={kind === "comment" ? `comment-${id}` : undefined}
              className="admin-block"
              data-selected={selectedId === id ? "true" : undefined}
              style={{ padding: 12 }}
            >
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div>
                  <span className="chip">{kind}</span>{" "}
                  <strong>{String(item.summary)}</strong>
                  <div className="kicker">
                    {String(item.at)}
                    {item.actor ? ` · ${String(item.actor)}` : ""}
                    {kind === "comment" && item.resource_type
                      ? ` · ${String(item.resource_type)} ${String(item.resource_id ?? "")}`
                      : ""}
                  </div>
                </div>
                {canDelete && (
                  <button className="btn" type="button" onClick={() => remove.mutate(id)}>
                    Delete
                  </button>
                )}
              </div>
              {item.body ? <p style={{ margin: "8px 0 0" }}>{String(item.body)}</p> : null}
            </article>
          );
        })}
      </div>
    </div>
  );
}

function Audit({ modelId }: { modelId: string }) {
  const [action, setAction] = useState("");
  const [resourceType, setResourceType] = useState("");
  const q = useQuery({
    queryKey: ["model-audit", modelId, action.trim(), resourceType.trim()],
    queryFn: () => client.modelAudit(modelId, action, resourceType),
  });
  return (
    <div className="page">
      <div className="row" style={{ marginBottom: 12, gap: 8 }}>
        <input
          className="search"
          style={{ maxWidth: 280 }}
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="Action"
          aria-label="Audit action filter"
        />
        <input
          className="search"
          style={{ maxWidth: 280 }}
          value={resourceType}
          onChange={(e) => setResourceType(e.target.value)}
          placeholder="Resource type"
          aria-label="Audit resource type filter"
        />
      </div>
      {q.isError && (
        <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />
      )}
      {q.isLoading && <div className="busy">Loading audit events…</div>}
      {!q.isLoading && !q.isError && (q.data ?? []).length === 0 && (
        <div className="empty">No audit events for this threat model yet.</div>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Action</th>
            <th>Resource</th>
          </tr>
        </thead>
        <tbody>
          {(q.data ?? []).map((e) => (
            <tr key={String(e.id)}>
              <td className="mono">{String(e.created_at)}</td>
              <td>{String(e.action)}</td>
              <td>
                {String(e.resource_type)} {String(e.resource_id ?? "")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function parseRiskAxes(models: Array<Record<string, unknown>> | undefined): {
  likelihood: number[];
  impact: number[];
  label: string;
} {
  const fallback = {
    likelihood: [1, 2, 3, 4, 5],
    impact: [1, 2, 3, 4, 5],
    label: "Default 5x5@1.0.0",
  };
  if (!models?.length) return fallback;
  const orgDefault = models.find((m) => m.is_default && m.organization_id);
  const anyDefault = models.find((m) => m.is_default);
  const chosen = orgDefault ?? anyDefault ?? models[0];
  if (!chosen) return fallback;
  let def: { likelihood?: unknown; impact?: unknown } = {};
  const raw = chosen.definition_json ?? chosen.definition;
  if (typeof raw === "string") {
    try {
      def = JSON.parse(raw) as { likelihood?: unknown; impact?: unknown };
    } catch {
      return fallback;
    }
  } else if (raw && typeof raw === "object") {
    def = raw as { likelihood?: unknown; impact?: unknown };
  }
  const likelihood = Array.isArray(def.likelihood)
    ? def.likelihood.map(Number).filter((n) => Number.isFinite(n))
    : fallback.likelihood;
  const impact = Array.isArray(def.impact)
    ? def.impact.map(Number).filter((n) => Number.isFinite(n))
    : fallback.impact;
  if (!likelihood.length || !impact.length) return fallback;
  return {
    likelihood,
    impact,
    label: `${String(chosen.name)}@${String(chosen.version)}`,
  };
}

function RiskMatrix({
  items,
  axes,
  label,
}: {
  items: Array<Record<string, unknown>>;
  axes: { likelihood: number[]; impact: number[] };
  label: string;
}) {
  const likelihood = axes.likelihood;
  const impact = [...axes.impact].reverse();
  const cells = impact.map((impactValue) =>
    likelihood.map(
      (likelihoodValue) =>
        items.filter(
          (r) =>
            Number(r.final_likelihood ?? r.calculated_likelihood) === likelihoodValue &&
            Number(r.final_impact ?? r.calculated_impact) === impactValue,
        ).length,
    ),
  );
  return (
    <div>
      <p className="kicker">
        {label}: cell counts use the final score after any override. Likelihood increases right; impact increases
        up.
      </p>
      <div
        className="matrix"
        role="img"
        aria-label={`Risk matrix ${label}`}
        style={{ gridTemplateColumns: `repeat(${likelihood.length}, 40px)` }}
      >
        {cells.flatMap((row, y) =>
          row.map((count, x) => (
            <div key={`${x}-${y}`} className={`matrix-cell ${count ? "hot" : ""}`}>
              {count || ""}
            </div>
          )),
        )}
      </div>
    </div>
  );
}

function Remediation({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const q = useQuery({ queryKey: ["remediation", modelId], queryFn: () => client.remediation(modelId) });
  const catalog = useWorkCatalog(modelId);
  const rows = q.data ?? [];
  const selected = rows.find((row) => String(row.id) === selectedId) ?? rows[0];
  const [status, setStatus] = useState<(typeof REMEDIATION_STATUSES)[number]>("in_progress");
  const [assignee, setAssignee] = useState("");
  const [dueAt, setDueAt] = useState("");
  const remediationEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.status ?? ""}|${selected?.assignee ?? ""}|${selected?.due_at ?? ""}`,
  );
  useEffect(() => {
    if (!remediationEdit) return;
    const next = String(remediationEdit.status ?? "open");
    if ((REMEDIATION_STATUSES as readonly string[]).includes(next)) {
      setStatus(next as (typeof REMEDIATION_STATUSES)[number]);
    }
    setAssignee(String(remediationEdit.assignee ?? ""));
    const rawDue = String(remediationEdit.due_at ?? "");
    setDueAt(rawDue.length >= 10 ? rawDue.slice(0, 10) : "");
  }, [remediationEdit]);
  const patch = useMutation({
    mutationFn: (id: string) =>
      client.patchRemediation(id, {
        status,
        assignee: assignee.trim(),
        due_at: dueAt.trim(),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      toast("Remediation updated");
    },
    onError: (err: Error) => toast(err.message),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        {q.isLoading && <div className="busy">Loading remediation…</div>}
        {!q.isLoading && rows.length === 0 && (
          <div className="empty">
            No remediation tasks yet. Accept a finding-backed threat, or open a task from Findings.
          </div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Task</th>
                <th>Assignee</th>
                <th>Due</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <tr
                  key={String(t.id)}
                  data-clickable="true"
                  data-selected={String(t.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(t.id))}
                >
                  <td>{String(t.title)}</td>
                  <td>{String(t.assignee ?? "—")}</td>
                  <td className="mono">{String(t.due_at ?? "—").slice(0, 10)}</td>
                  <td>{prettyStatus(String(t.status))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <WorkInspector
        modelId={modelId}
        kind="remediation"
        selected={selected}
        catalog={catalog}
        empty="Select a remediation task to read its evidence and jump to the parent finding."
        actions={
          selected ? (
            <div className="stack" style={{ gap: 10 }}>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Status</span>
                <select
                  aria-label="Remediation status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as (typeof REMEDIATION_STATUSES)[number])}
                >
                  {REMEDIATION_STATUSES.map((item) => (
                    <option key={item} value={item}>
                      {prettyStatus(item)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Assignee</span>
                <input
                  className="search"
                  aria-label="Remediation assignee"
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  placeholder="Owner or team"
                />
              </label>
              <label className="stack" style={{ gap: 4 }}>
                <span className="kicker">Due date</span>
                <input
                  type="date"
                  aria-label="Remediation due date"
                  value={dueAt}
                  onChange={(e) => setDueAt(e.target.value)}
                />
              </label>
              <button
                className="btn btn-primary"
                type="button"
                disabled={patch.isPending}
                onClick={() => patch.mutate(String(selected.id))}
              >
                Save remediation
              </button>
            </div>
          ) : null
        }
      />
    </div>
  );
}

function Revisions({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const revisions = useQuery({ queryKey: ["revisions", modelId], queryFn: () => client.revisions(modelId) });
  const snapshots = useQuery({ queryKey: ["snapshots", modelId], queryFn: () => client.snapshots(modelId) });
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const snapshot = useMutation({
    mutationFn: () => client.createSnapshot(modelId, `snapshot-${Date.now()}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["snapshots", modelId] });
      void qc.invalidateQueries({ queryKey: ["revisions", modelId] });
      toast("Named snapshot created");
    },
    onError: (err: Error) => toast(err.message),
  });
  const restore = useMutation({
    mutationFn: (id: string) => client.restoreSnapshot(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      toast("Snapshot restored");
    },
    onError: (err: Error) => toast(err.message),
  });
  const diff = useQuery({
    queryKey: ["diff", modelId, from, to],
    queryFn: () => client.diff(modelId, from, to),
    enabled: Boolean(from && to),
  });
  const focusOnCanvas = (id: string) => {
    setFocusIds([id]);
    setTab("canvas");
  };
  const openDomain = (tab: WorkspaceTab, id: string) => {
    setSelectedId(id);
    setTab(tab);
  };
  const section = (
    title: string,
    data: { added: Array<{ id: string; label: string; open_id?: string }>; removed: Array<{ id: string; label: string; open_id?: string }>; changed: Array<{ id: string; label: string; fields: string[]; open_id?: string }> } | undefined,
    onOpen?: (id: string) => void,
  ) => {
    if (!data) return null;
    const empty = data.added.length === 0 && data.removed.length === 0 && data.changed.length === 0;
    const open = onOpen ?? focusOnCanvas;
    const targetOf = (item: { id: string; open_id?: string }) => item.open_id || item.id;
    return (
      <div className="stack" style={{ gap: 8 }}>
        <h3 style={{ margin: 0, fontSize: 14 }}>{title}</h3>
        {empty ? (
          <p className="kicker" style={{ margin: 0 }}>
            No changes
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Change</th>
                <th>Item</th>
                <th>Detail</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {data.added.map((item) => (
                <tr key={`added-${item.id}`}>
                  <td>Added</td>
                  <td>{item.label}</td>
                  <td className="mono">{item.id}</td>
                  <td>
                    <button className="btn" type="button" onClick={() => open(targetOf(item))}>
                      Open
                    </button>
                  </td>
                </tr>
              ))}
              {data.removed.map((item) => (
                <tr key={`removed-${item.id}`}>
                  <td>Removed</td>
                  <td>{item.label}</td>
                  <td className="mono">{item.id}</td>
                  <td>
                    <button className="btn" type="button" onClick={() => open(targetOf(item))}>
                      Open
                    </button>
                  </td>
                </tr>
              ))}
              {data.changed.map((item) => (
                <tr key={`changed-${item.id}`}>
                  <td>Changed</td>
                  <td>{item.label}</td>
                  <td>{item.fields.join(", ")}</td>
                  <td>
                    <button className="btn" type="button" onClick={() => open(targetOf(item))}>
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    );
  };
  const emptyDiff = { added: [], removed: [], changed: [] };
  return (
    <div className="page">
      <div className="row">
        <button className="btn btn-primary" onClick={() => snapshot.mutate()} disabled={snapshot.isPending}>
          Create snapshot
        </button>
        <select value={from} onChange={(e) => setFrom(e.target.value)} aria-label="Diff from revision">
          <option value="">From revision</option>
          {(revisions.data ?? []).map((r) => (
            <option key={String(r.id)} value={String(r.id)}>
              r{String(r.revision_number)}
            </option>
          ))}
        </select>
        <select value={to} onChange={(e) => setTo(e.target.value)} aria-label="Diff to revision">
          <option value="">To revision</option>
          {(revisions.data ?? []).map((r) => (
            <option key={String(r.id)} value={String(r.id)}>
              r{String(r.revision_number)}
            </option>
          ))}
        </select>
      </div>
      {diff.data && (
        <div className="stack" style={{ gap: 16 }}>
          <p className="kicker" style={{ margin: 0 }}>
            {diff.data.scope} compare r{diff.data.from_revision} → r{diff.data.to_revision}
            {" · "}
            elements +{diff.data.elements.added.length}/−{diff.data.elements.removed.length}/~{diff.data.elements.changed.length}
            {", "}
            threats +{(diff.data.threats ?? emptyDiff).added.length}/−{(diff.data.threats ?? emptyDiff).removed.length}/~
            {(diff.data.threats ?? emptyDiff).changed.length}
          </p>
          <p className="kicker" style={{ margin: 0 }}>
            {diff.data.note}
          </p>
          {section("Elements", diff.data.elements)}
          {section("Flows", diff.data.flows)}
          {section("Boundaries", diff.data.boundaries)}
          {section("Threats", diff.data.threats ?? emptyDiff, (id) => openDomain("threats", id))}
          {section("Risks", diff.data.risks ?? emptyDiff, (id) => openDomain("risks", id))}
          {section("Candidates", diff.data.candidates ?? emptyDiff, (id) => openDomain("candidates", id))}
          {section("Controls", diff.data.controls ?? emptyDiff, (id) => openDomain("controls", id))}
          {section("Findings", diff.data.findings ?? emptyDiff, (id) => openDomain("findings", id))}
          {section("Remediation", diff.data.remediations ?? emptyDiff, (id) => openDomain("remediation", id))}
          {section("Assets", diff.data.assets ?? emptyDiff, (id) => openDomain("assets", id))}
          {section("Data", diff.data.data ?? emptyDiff, (id) => openDomain("assets", id))}
          {section("Comments", diff.data.comments ?? emptyDiff, (id) => openDomain("activity", id))}
          {section("References", diff.data.references ?? emptyDiff, (id) => openDomain("evidence", id))}
          {section("Rule exceptions", diff.data.rule_exceptions ?? emptyDiff, (id) => openDomain("candidates", id))}
          {section("Treatments", diff.data.treatments ?? emptyDiff, (id) => openDomain("risks", id))}
          {section("Verifications", diff.data.verifications ?? emptyDiff, (id) => openDomain("controls", id))}
          {section("Evidence", diff.data.evidence ?? emptyDiff, (id) => openDomain("evidence", id))}
        </div>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>Revision</th>
            <th>Summary</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody>
          {(revisions.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td className="mono">{String(r.revision_number)}</td>
              <td>{String(r.summary ?? "")}</td>
              <td className="mono">{String(r.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="table">
        <thead>
          <tr>
            <th>Snapshot</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {(snapshots.data ?? []).map((s) => (
            <tr key={String(s.id)}>
              <td>{String(s.name)}</td>
              <td>
                <button className="btn" onClick={() => restore.mutate(String(s.id))}>
                  Restore
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ReferencesPanel({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const [relatedType, setRelatedType] = useState("threat");
  const [relatedId, setRelatedId] = useState("");
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const references = useQuery({
    queryKey: ["references", modelId],
    queryFn: () => client.references(modelId),
  });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({
    queryKey: ["scenarios", modelId],
    queryFn: () => client.scenarios(modelId),
  });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const findings = useQuery({
    queryKey: ["findings", modelId],
    queryFn: () => client.findings(modelId),
  });
  const candidates = useQuery({
    queryKey: ["candidates", modelId],
    queryFn: () => client.candidates(modelId),
  });
  const remediations = useQuery({
    queryKey: ["remediation", modelId],
    queryFn: () => client.remediation(modelId),
  });
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`reference-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, references.data]);
  const relatedOptions = useMemo(() => {
    if (relatedType === "threat") {
      return (threats.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "scenario") {
      return (scenarios.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "risk") {
      return (risks.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "control") {
      return (controls.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.control_id ?? row.title ?? row.id),
      }));
    }
    if (relatedType === "finding") {
      return (findings.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "candidate") {
      return (candidates.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "remediation") {
      return (remediations.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    return [];
  }, [
    relatedType,
    threats.data,
    scenarios.data,
    risks.data,
    controls.data,
    findings.data,
    candidates.data,
    remediations.data,
  ]);
  const create = useMutation({
    mutationFn: () =>
      client.createReference(modelId, {
        related_type: relatedType,
        related_id: relatedId.trim(),
        title: title.trim(),
        url: url.trim(),
      }),
    onSuccess: async () => {
      setTitle("");
      setUrl("");
      setRelatedId("");
      toast("Reference recorded");
      await qc.invalidateQueries({ queryKey: ["references", modelId] });
    },
    onError: (error: Error) => toast(error.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteReference(id),
    onSuccess: async () => {
      toast("Reference removed");
      await qc.invalidateQueries({ queryKey: ["references", modelId] });
    },
    onError: (error: Error) => toast(error.message),
  });
  const rows = references.data ?? [];
  return (
    <div className="page" style={{ paddingTop: 0 }}>
      <h2 className="display" style={{ fontSize: 22, marginTop: 8 }}>
        References
      </h2>
      <p className="kicker">Link an external page to a record that already exists on this model.</p>
      <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap", alignItems: "end" }}>
        <label className="field" style={{ minWidth: 140 }}>
          <span>Record</span>
          <select
            value={relatedType}
            onChange={(e) => {
              setRelatedType(e.target.value);
              setRelatedId("");
            }}
            aria-label="Reference record type"
          >
            <option value="threat">Threat</option>
            <option value="scenario">Scenario</option>
            <option value="risk">Risk</option>
            <option value="control">Control</option>
            <option value="finding">Finding</option>
            <option value="candidate">Candidate</option>
            <option value="remediation">Remediation</option>
          </select>
        </label>
        <label className="field" style={{ minWidth: 180 }}>
          <span>Record</span>
          <select
            value={relatedId}
            onChange={(e) => setRelatedId(e.target.value)}
            aria-label="Reference related record"
          >
            <option value="">Select…</option>
            {relatedOptions.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>
        <label className="field" style={{ flex: "1 1 160px", minWidth: 140 }}>
          <span>Title</span>
          <input
            className="search"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            aria-label="Reference title"
          />
        </label>
        <label className="field" style={{ flex: "2 1 220px", minWidth: 180 }}>
          <span>URL</span>
          <input
            className="search"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://"
            aria-label="Reference URL"
          />
        </label>
        <button
          className="btn primary"
          type="button"
          disabled={create.isPending || !title.trim() || !url.trim() || !relatedId.trim()}
          onClick={() => create.mutate()}
        >
          Record reference
        </button>
      </div>
      {references.isLoading && <div className="busy">Loading…</div>}
      {!references.isLoading && rows.length === 0 && (
        <div className="empty">No external references on this model yet.</div>
      )}
      <ul>
        {rows.map((row) => {
          const rowId = String(row.id);
          return (
          <li
            key={rowId}
            id={`reference-${rowId}`}
            data-selected={selectedId === rowId ? "true" : undefined}
          >
            <a href={String(row.url ?? "")}>{String(row.title ?? row.url)}</a>
            {" · "}
            {String(row.related_type)} {String(row.related_id)}
            <button className="btn" type="button" onClick={() => remove.mutate(rowId)}>
              Remove reference
            </button>
          </li>
          );
        })}
      </ul>
    </div>
  );
}

function EvidencePanel({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const [kind, setKind] = useState<"note" | "url" | "file">("note");
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [relatedType, setRelatedType] = useState("");
  const [relatedId, setRelatedId] = useState("");
  const [filter, setFilter] = useState("");
  const evidence = useQuery({ queryKey: ["evidence", modelId], queryFn: () => client.evidence(modelId) });
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`evidence-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, evidence.data]);
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const scenarios = useQuery({
    queryKey: ["scenarios", modelId],
    queryFn: () => client.scenarios(modelId),
  });
  const risks = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const findings = useQuery({
    queryKey: ["findings", modelId],
    queryFn: () => client.findings(modelId),
  });
  const candidates = useQuery({
    queryKey: ["candidates", modelId],
    queryFn: () => client.candidates(modelId),
  });
  const remediations = useQuery({
    queryKey: ["remediation", modelId],
    queryFn: () => client.remediation(modelId),
  });
  const create = useMutation({
    mutationFn: () => {
      const related_type = relatedType || undefined;
      const related_id = relatedId.trim() || undefined;
      if (kind === "file") {
        if (!file) throw new Error("Choose a file to upload");
        return client.uploadEvidence(modelId, {
          file,
          title: title.trim() || undefined,
          related_type,
          related_id,
        });
      }
      const trimmedTitle = title.trim();
      if (!trimmedTitle) throw new Error("Evidence title is required");
      if (kind === "note" && !note.trim()) throw new Error("Evidence note is required");
      if (kind === "url" && !url.trim()) throw new Error("Evidence URL is required");
      return client.createEvidence(modelId, {
        kind,
        title: trimmedTitle,
        body: kind === "note" ? JSON.stringify({ text: note.trim() }) : undefined,
        url: kind === "url" ? url.trim() : undefined,
        related_type,
        related_id,
      });
    },
    onSuccess: () => {
      setTitle("");
      setNote("");
      setUrl("");
      setFile(null);
      setRelatedId("");
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      toast("Evidence recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const download = useMutation({
    mutationFn: (id: string) => client.downloadEvidenceContent(id),
    onSuccess: ({ blob, filename }) => {
      const href = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = href;
      anchor.download = filename;
      anchor.click();
      URL.revokeObjectURL(href);
    },
    onError: (err: Error) => toast(err.message),
  });
  const removeEvidence = useMutation({
    mutationFn: (id: string) => client.deleteEvidence(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      setSelectedId("");
      toast("Evidence removed");
    },
    onError: (err: Error) => toast(err.message),
  });
  const relatedOptions = useMemo(() => {
    if (relatedType === "threat") {
      return (threats.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "scenario") {
      return (scenarios.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "risk") {
      return (risks.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "control") {
      return (controls.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.control_id ?? row.title ?? row.id),
      }));
    }
    if (relatedType === "finding") {
      return (findings.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "candidate") {
      return (candidates.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    if (relatedType === "remediation") {
      return (remediations.data ?? []).map((row) => ({
        id: String(row.id),
        label: String(row.title ?? row.id),
      }));
    }
    return [];
  }, [
    relatedType,
    threats.data,
    scenarios.data,
    risks.data,
    controls.data,
    findings.data,
    candidates.data,
    remediations.data,
  ]);
  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (evidence.data ?? []).filter((row) => {
      if (!q) return true;
      return [row.title, row.kind, row.related_type, row.url, row.body, row.storage_ref]
        .map((v) => String(v ?? "").toLowerCase())
        .some((v) => v.includes(q));
    });
  }, [evidence.data, filter]);

  return (
    <div className="page" style={{ paddingTop: 12 }}>
      <h2 className="display" style={{ fontSize: 22, marginTop: 0 }}>
        Evidence
      </h2>
      <p className="kicker">
        Cite notes, URLs, or uploaded files against threats, scenarios, risks, controls, findings, candidates, or remediation. Do not invent evidence.
      </p>
      <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap", alignItems: "end" }}>
        <label className="field" style={{ minWidth: 140 }}>
          <span>Kind</span>
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as "note" | "url" | "file")}
            aria-label="Evidence kind"
          >
            <option value="note">Note</option>
            <option value="url">URL</option>
            <option value="file">File</option>
          </select>
        </label>
        <label className="field" style={{ flex: "1 1 180px", minWidth: 160 }}>
          <span>Title</span>
          <input
            className="search"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={kind === "file" ? "Optional label" : "Short label"}
            aria-label="Evidence title"
          />
        </label>
        {kind === "note" ? (
          <label className="field" style={{ flex: "2 1 240px", minWidth: 200 }}>
            <span>Note</span>
            <input
              className="search"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Observed fact or citation"
              aria-label="Evidence note"
            />
          </label>
        ) : null}
        {kind === "url" ? (
          <label className="field" style={{ flex: "2 1 240px", minWidth: 200 }}>
            <span>URL</span>
            <input
              className="search"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://"
              aria-label="Evidence URL"
            />
          </label>
        ) : null}
        {kind === "file" ? (
          <label className="field" style={{ flex: "2 1 240px", minWidth: 200 }}>
            <span>File (max 2 MiB)</span>
            <input
              type="file"
              aria-label="Evidence file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </label>
        ) : null}
        <label className="field" style={{ minWidth: 140 }}>
          <span>Related</span>
          <select
            value={relatedType}
            onChange={(e) => {
              setRelatedType(e.target.value);
              setRelatedId("");
            }}
            aria-label="Related record type"
          >
            <option value="">None</option>
            <option value="threat">Threat</option>
            <option value="scenario">Scenario</option>
            <option value="risk">Risk</option>
            <option value="control">Control</option>
            <option value="finding">Finding</option>
            <option value="candidate">Candidate</option>
            <option value="remediation">Remediation</option>
          </select>
        </label>
        {relatedType ? (
          <label className="field" style={{ minWidth: 180 }}>
            <span>Record</span>
            <select
              value={relatedId}
              onChange={(e) => setRelatedId(e.target.value)}
              aria-label="Related record"
            >
              <option value="">Select…</option>
              {relatedOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <button
          className="btn btn-primary"
          type="button"
          disabled={
            create.isPending ||
            (kind === "file"
              ? !file || (Boolean(relatedType) && !relatedId.trim())
              : !title.trim() ||
                (kind === "note" ? !note.trim() : !url.trim()) ||
                (Boolean(relatedType) && !relatedId.trim()))
          }
          onClick={() => create.mutate()}
        >
          Add evidence
        </button>
      </div>
      <div className="row" style={{ marginBottom: 10 }}>
        <input
          className="search"
          style={{ maxWidth: 280 }}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter evidence"
          aria-label="Filter evidence"
        />
      </div>
      {evidence.isError && (
        <QueryError message={(evidence.error as Error).message} onRetry={() => void evidence.refetch()} />
      )}
      {evidence.isLoading && <div className="busy">Loading evidence…</div>}
      {!evidence.isLoading && !evidence.isError && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Kind</th>
                <th>Related</th>
                <th>Content</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {visible.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No evidence yet. Add a note, URL, or file citation for this model.
                  </td>
                </tr>
              ) : (
                visible.map((row) => {
                  const rowId = String(row.id);
                  const kindLabel = String(row.kind ?? "");
                  const content =
                    kindLabel === "url"
                      ? String(row.url ?? "—")
                      : kindLabel === "file"
                        ? String(
                            (() => {
                              try {
                                return JSON.parse(String(row.body ?? "{}"))?.filename ?? row.storage_ref;
                              } catch {
                                return row.storage_ref ?? "—";
                              }
                            })(),
                          )
                        : evidenceText(String(row.body ?? ""));
                  return (
                    <tr
                      key={rowId}
                      id={`evidence-${rowId}`}
                      data-selected={selectedId === rowId ? "true" : undefined}
                      onClick={() => setSelectedId(rowId)}
                    >
                      <td>{String(row.title)}</td>
                      <td>
                        <span className="chip">{prettyStatus(kindLabel)}</span>
                      </td>
                      <td>
                        {row.related_type
                          ? `${prettyStatus(String(row.related_type))} · ${String(row.related_id ?? "").slice(0, 8)}`
                          : "—"}
                      </td>
                      <td>
                        {kindLabel === "url" && row.url ? (
                          <a href={String(row.url)} target="_blank" rel="noreferrer">
                            {String(row.url)}
                          </a>
                        ) : (
                          content || "—"
                        )}
                      </td>
                      <td className="mono">{String(row.created_at ?? "").slice(0, 19)}</td>
                      <td>
                        {kindLabel === "file" && row.storage_ref ? (
                          <button
                            className="btn"
                            type="button"
                            disabled={download.isPending}
                            onClick={() => download.mutate(String(row.id))}
                          >
                            Download
                          </button>
                        ) : null}
                        <button
                          className="btn"
                          type="button"
                          disabled={removeEvidence.isPending}
                          onClick={() => removeEvidence.mutate(String(row.id))}
                          aria-label="Remove evidence"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AssetsData({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const setTab = useUi((s) => s.setTab);
  const selectedId = useUi((s) => s.selectedId);
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`inventory-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId]);
  const [assetName, setAssetName] = useState("");
  const [assetClass, setAssetClass] = useState("confidential");
  const [dataName, setDataName] = useState("");
  const [dataSensitivity, setDataSensitivity] = useState("high");
  const [linkByAsset, setLinkByAsset] = useState<Record<string, string>>({});
  const [linkByData, setLinkByData] = useState<Record<string, string>>({});
  const assets = useQuery({ queryKey: ["assets", modelId], queryFn: () => client.assets(modelId) });
  const architecture = useQuery({
    queryKey: ["architecture", modelId],
    queryFn: () => client.architecture(modelId),
  });
  const dataObjects = useQuery({
    queryKey: ["data-objects", modelId],
    queryFn: () => client.dataObjects(modelId),
  });
  const elements = architecture.data?.elements ?? [];
  const createAsset = useMutation({
    mutationFn: () =>
      client.createAsset(modelId, {
        name: assetName.trim(),
        classification: assetClass.trim() || undefined,
      }),
    onSuccess: () => {
      setAssetName("");
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      toast("Asset recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const createData = useMutation({
    mutationFn: () =>
      client.createDataObject(modelId, {
        name: dataName.trim(),
        sensitivity: dataSensitivity.trim() || undefined,
        classification: "business",
      }),
    onSuccess: () => {
      setDataName("");
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      toast("Data object recorded");
    },
    onError: (err: Error) => toast(err.message),
  });
  const removeAsset = useMutation({
    mutationFn: (id: string) => client.deleteAsset(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      toast("Asset removed");
    },
    onError: (err: Error) => toast(err.message),
  });
  const removeData = useMutation({
    mutationFn: (id: string) => client.deleteDataObject(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      toast("Data object removed");
    },
    onError: (err: Error) => toast(err.message),
  });
  const linkAsset = useMutation({
    mutationFn: ({ id, elementIds }: { id: string; elementIds: string[] }) =>
      client.patchAsset(id, { element_ids: elementIds }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      toast("Asset linked to architecture");
    },
    onError: (err: Error) => toast(err.message),
  });
  const linkData = useMutation({
    mutationFn: ({ id, elementIds }: { id: string; elementIds: string[] }) =>
      client.patchDataObject(id, { element_ids: elementIds }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      toast("Data object linked to architecture");
    },
    onError: (err: Error) => toast(err.message),
  });

  return (
    <div className="workspace-body">
      <div className="page" style={{ paddingTop: 12 }}>
        <h2 className="display" style={{ fontSize: 22, marginTop: 0 }}>
          Assets
        </h2>
        <p className="kicker">
          Business assets in scope for this threat model — link them to canvas elements when known.
        </p>
        <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
          <input
            className="search"
            style={{ maxWidth: 220 }}
            value={assetName}
            onChange={(e) => setAssetName(e.target.value)}
            placeholder="Asset name"
            aria-label="Asset name"
          />
          <select
            value={assetClass}
            onChange={(e) => setAssetClass(e.target.value)}
            aria-label="Asset classification"
          >
            <option value="public">public</option>
            <option value="internal">internal</option>
            <option value="confidential">confidential</option>
            <option value="restricted">restricted</option>
          </select>
          <button
            className="btn btn-primary"
            disabled={!assetName.trim() || createAsset.isPending}
            onClick={() => createAsset.mutate()}
          >
            Add asset
          </button>
        </div>
        {assets.isError && (
          <QueryError message={(assets.error as Error).message} onRetry={() => void assets.refetch()} />
        )}
        {!assets.isLoading && (assets.data?.length ?? 0) === 0 && (
          <div className="empty">No assets yet. Record what you are protecting.</div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Classification</th>
                <th>Linked elements</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(assets.data ?? []).map((row) => {
                const assetId = String(row.id);
                const linked = assetElementIds(row);
                const linkedNames = linked
                  .map((id) => elements.find((el) => el.id === id)?.name ?? id)
                  .join(", ");
                const pick = linkByAsset[assetId] ?? "";
                return (
                  <tr
                    key={assetId}
                    id={`inventory-${assetId}`}
                    data-selected={selectedId === assetId ? "true" : undefined}
                  >
                    <td>{String(row.name)}</td>
                    <td className="mono">{String(row.classification ?? "—")}</td>
                    <td>
                      <div className="stack" style={{ gap: 6 }}>
                        <span className="mono">{linkedNames || "—"}</span>
                        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                          <select
                            aria-label={`Link element for ${String(row.name)}`}
                            value={pick}
                            onChange={(e) =>
                              setLinkByAsset((prev) => ({ ...prev, [assetId]: e.target.value }))
                            }
                          >
                            <option value="">Select element</option>
                            {elements.map((el) => (
                              <option key={el.id} value={el.id}>
                                {el.name}
                              </option>
                            ))}
                          </select>
                          <button
                            className="btn"
                            type="button"
                            disabled={!pick || linkAsset.isPending}
                            onClick={() => {
                              const next = linked.includes(pick) ? linked : [...linked, pick];
                              linkAsset.mutate({ id: assetId, elementIds: next });
                            }}
                          >
                            Link
                          </button>
                          {linked.length > 0 ? (
                            <>
                              <button
                                className="btn"
                                type="button"
                                disabled={linkAsset.isPending}
                                onClick={() => {
                                  setFocusIds(linked);
                                  setTab("canvas");
                                }}
                              >
                                Show on canvas
                              </button>
                              <button
                                className="btn"
                                type="button"
                                disabled={linkAsset.isPending}
                                onClick={() => linkAsset.mutate({ id: assetId, elementIds: [] })}
                              >
                                Clear links
                              </button>
                            </>
                          ) : null}
                        </div>
                      </div>
                    </td>
                    <td>
                      <button
                        className="btn"
                        type="button"
                        disabled={removeAsset.isPending}
                        onClick={() => removeAsset.mutate(assetId)}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <h2 className="display" style={{ fontSize: 22, marginTop: 28 }}>
          Data objects
        </h2>
        <p className="kicker">Sensitive data types that may flow through the architecture — link them to components or stores.</p>
        <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
          <input
            className="search"
            style={{ maxWidth: 220 }}
            value={dataName}
            onChange={(e) => setDataName(e.target.value)}
            placeholder="Data object name"
            aria-label="Data object name"
          />
          <select
            value={dataSensitivity}
            onChange={(e) => setDataSensitivity(e.target.value)}
            aria-label="Data sensitivity"
          >
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
          <button
            className="btn btn-primary"
            disabled={!dataName.trim() || createData.isPending}
            onClick={() => createData.mutate()}
          >
            Add data
          </button>
        </div>
        {dataObjects.isError && (
          <QueryError
            message={(dataObjects.error as Error).message}
            onRetry={() => void dataObjects.refetch()}
          />
        )}
        {!dataObjects.isLoading && (dataObjects.data?.length ?? 0) === 0 && (
          <div className="empty">No data objects yet. Name the data categories at risk.</div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Sensitivity</th>
                <th>Linked elements</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(dataObjects.data ?? []).map((row) => {
                const dataId = String(row.id);
                const linked = assetElementIds(row);
                const linkedNames = linked
                  .map((id) => elements.find((el) => el.id === id)?.name ?? id)
                  .join(", ");
                const pick = linkByData[dataId] ?? "";
                return (
                  <tr
                    key={dataId}
                    id={`inventory-${dataId}`}
                    data-selected={selectedId === dataId ? "true" : undefined}
                  >
                    <td>{String(row.name)}</td>
                    <td className="mono">{String(row.sensitivity ?? "—")}</td>
                    <td>
                      <div className="stack" style={{ gap: 6 }}>
                        <span className="mono">{linkedNames || "—"}</span>
                        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                          <select
                            aria-label={`Link element for ${String(row.name)}`}
                            value={pick}
                            onChange={(e) =>
                              setLinkByData((prev) => ({ ...prev, [dataId]: e.target.value }))
                            }
                          >
                            <option value="">Select element</option>
                            {elements.map((el) => (
                              <option key={el.id} value={el.id}>
                                {el.name}
                              </option>
                            ))}
                          </select>
                          <button
                            className="btn"
                            type="button"
                            disabled={!pick || linkData.isPending}
                            onClick={() => {
                              const next = linked.includes(pick) ? linked : [...linked, pick];
                              linkData.mutate({ id: dataId, elementIds: next });
                            }}
                          >
                            Link
                          </button>
                          {linked.length > 0 ? (
                            <>
                              <button
                                className="btn"
                                type="button"
                                disabled={linkData.isPending}
                                onClick={() => {
                                  setFocusIds(linked);
                                  setTab("canvas");
                                }}
                              >
                                Show on canvas
                              </button>
                              <button
                                className="btn"
                                type="button"
                                disabled={linkData.isPending}
                                onClick={() => linkData.mutate({ id: dataId, elementIds: [] })}
                              >
                                Clear links
                              </button>
                            </>
                          ) : null}
                        </div>
                      </div>
                    </td>
                    <td>
                      <button
                        className="btn"
                        type="button"
                        disabled={removeData.isPending}
                        onClick={() => removeData.mutate(dataId)}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function Libraries({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const model = useQuery({ queryKey: ["model", modelId], queryFn: () => client.model(modelId) });
  const projectId = typeof model.data?.project_id === "string" ? model.data.project_id : "";
  const architecture = useQuery({
    queryKey: ["architecture", modelId],
    queryFn: () => client.architecture(modelId),
  });
  const threats = useQuery({
    queryKey: ["libraries", projectId],
    queryFn: () => client.libraries(projectId || undefined),
    enabled: Boolean(projectId) || model.isSuccess,
  });
  const controls = useQuery({ queryKey: ["control-catalog"], queryFn: client.controlCatalog });
  const [libraryId, setLibraryId] = useState("project-threat");
  const [libraryName, setLibraryName] = useState("Project threat");
  const [severity, setSeverity] = useState("medium");
  const [affectedIds, setAffectedIds] = useState("");
  const createProjectItem = useMutation({
    mutationFn: () =>
      client.createLibrary({
        library_id: libraryId,
        name: libraryName,
        severity,
        stride: "spoofing",
        taxonomy: [{ scheme: "STRIDE", key: "spoofing" }],
        project_id: projectId,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["libraries"] });
      toast("Project library item created");
    },
    onError: (err: Error) => toast(err.message),
  });
  const addThreat = useMutation({
    mutationFn: (id: string) => {
      const elements = affectedIds
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      return client.createThreat(modelId, {
        library_id: id,
        affected_element_ids: elements.length > 0 ? elements : undefined,
      });
    },
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      setSelectedId(String(row.id));
      setTab("threats");
      toast("Threat added from library");
    },
    onError: (err: Error) => toast(err.message),
  });
  const addControl = useMutation({
    mutationFn: (controlId: string) => client.createControl(modelId, { control_id: controlId }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      setSelectedId(String(row.id));
      setTab("controls");
      toast("Control added to this model");
    },
    onError: (err: Error) => toast(err.message),
  });
  const elementOptions = architecture.data?.elements ?? [];
  return (
    <div className="page">
      <h2 className="display" style={{ fontSize: 22 }}>
        Threat library
      </h2>
      <p className="kicker">
        Showing global, organization, and this project&apos;s library items. Add to the model creates a formal threat
        plus scenario, risk, finding, and remediation.
      </p>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          if (!projectId) {
            toast("Model has no project");
            return;
          }
          createProjectItem.mutate();
        }}
      >
        <input
          className="search"
          style={{ width: 160 }}
          value={libraryId}
          onChange={(e) => setLibraryId(e.target.value)}
          aria-label="Project library id"
          placeholder="library id"
        />
        <input
          className="search"
          style={{ width: 180 }}
          value={libraryName}
          onChange={(e) => setLibraryName(e.target.value)}
          aria-label="Project library name"
          placeholder="name"
        />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
          <option value="low">low</option>
          <option value="medium">medium</option>
          <option value="high">high</option>
          <option value="critical">critical</option>
        </select>
        <button className="btn btn-primary" type="submit" disabled={createProjectItem.isPending || !projectId}>
          Add project library item
        </button>
      </form>
      <label className="stack" style={{ gap: 4, maxWidth: 480 }}>
        <span className="kicker">Affected element ids when adding (comma-separated, optional)</span>
        <input
          className="search"
          value={affectedIds}
          onChange={(e) => setAffectedIds(e.target.value)}
          aria-label="Affected element ids"
          placeholder={elementOptions.map((el) => el.id).slice(0, 3).join(", ") || "element-id"}
          list="library-affected-elements"
        />
        <datalist id="library-affected-elements">
          {elementOptions.map((el) => (
            <option key={el.id} value={el.id}>
              {el.name}
            </option>
          ))}
        </datalist>
      </label>
      <table className="table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Scope</th>
            <th>Severity</th>
            <th>STRIDE</th>
            <th>Taxonomy</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(threats.data ?? []).map((t) => (
            <tr key={String(t.id ?? t.library_id)}>
              <td>{String(t.name)}</td>
              <td>{String(t.scope ?? "global")}</td>
              <td>{String(t.severity)}</td>
              <td>{String(t.stride)}</td>
              <td className="mono" style={{ fontSize: 12 }}>
                {formatTaxonomy(t)}
              </td>
              <td>
                <button
                  className="btn"
                  type="button"
                  disabled={addThreat.isPending}
                  onClick={() => addThreat.mutate(String(t.library_id))}
                >
                  Add to model
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2 className="display" style={{ fontSize: 22 }}>
        Control catalog
      </h2>
      <p className="kicker">Add a catalog control as an implementation on this threat model, then verify it under Controls.</p>
      <table className="table">
        <thead>
          <tr>
            <th>Control</th>
            <th>Description</th>
            <th>Evidence required</th>
            <th>Taxonomy</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(controls.data ?? []).map((c) => (
            <tr key={String(c.control_id)}>
              <td>{String(c.name ?? c.control_id)}</td>
              <td>{String(c.description ?? "")}</td>
              <td>{String(c.evidence_requirements ?? "")}</td>
              <td className="mono" style={{ fontSize: 12 }}>
                {formatTaxonomy(c)}
              </td>
              <td>
                <button
                  className="btn"
                  type="button"
                  disabled={addControl.isPending}
                  onClick={() => addControl.mutate(String(c.control_id))}
                >
                  Add control
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
