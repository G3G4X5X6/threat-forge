import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import * as Tabs from "@radix-ui/react-tabs";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import type {
  AuthUser,
  Candidate,
  EntityDiff,
  ImportDraft,
  Issue,
  RiskBreakdown,
  RiskMethod,
  RiskModelShape,
  PatchSecurityRequirementBody,
  VerifySecurityRequirementBody,
} from "../api";
import {
  buildRequirementPatch,
  buildRequirementVerifyBody,
  parseRequirementElementIds,
  REQUIREMENT_PRIORITIES,
  REQUIREMENT_VERIFICATION_METHODS,
  REQUIREMENT_VERIFICATION_RESULTS,
  requirementEditDraft,
  requirementVerifyDraft,
  toggleElementId,
  type RequirementEditDraft,
  type RequirementVerifyDraft,
} from "../lib/security-requirements";
import {
  canvasSelectionForModel,
  defaultElementSelection,
  pruneMissingElementIds,
  riskTitleForThreat,
  sameElementIds,
  threatElementIds,
  threatIdForRisk,
} from "../lib/threat-elements";
import { client, CVSS31_METRICS, DREAD_FACTORS } from "../api";
import {
  gateScoreUnit,
  GATE_SEVERITIES,
  gatePolicySummary,
  parseGatePolicy,
  releaseGateBadge,
  type GatePolicy,
} from "../lib/gate-policy";
import ArchitectureCanvas from "../canvas/ArchitectureCanvas";
import { cellClassWithPath, filterAttackTechniques, navigatorDownloadName, pathTechniqueSet } from "../lib/attack";
import {
  acceptedThreatForCandidate,
  affectedIdsForRecord,
  evidenceForRelated,
  issueOpenTarget,
  parseAffectedIds,
  scenarioTitleForRisk,
  workChainForThreat,
  type LinkedRecord,
} from "../canvas/graph";
import QueryError from "../components/QueryError";
import Shell from "../components/Shell";
import { useRecordSnapshot } from "../lib/record-snapshot";
import {
  defaultRemediationTitle,
  filterRemediationByStatus,
  nextRemediationTitle,
  remediationOverdue,
  REMEDIATION_STATUS_FILTERS,
  type RemediationStatusFilter,
} from "../lib/remediation";
import {
  expiredAcceptanceDate,
  latestTreatmentId,
  treatmentReviewDateSuffix,
} from "../lib/acceptance-expiry";
import {
  suppressionExpiryLine,
  suppressionExpiryShown,
  suppressionExpirySuffix,
} from "../lib/suppression-expiry";
import { EXAMPLE_MODEL, evidenceText, formatDate, formatDateTime, nextTransition, prettyStatus, reviewReasonValid, downloadBlob, downloadText, breakdownSummary, riskBreakdownTotal, riskBreakdownValid, riskOverrideValid, riskLevelFor, riskScoreText, parseCvssVector, gateBlockerTarget, filterRisks, riskBlocksRelease, riskMethodsPresent, sortRisks, defaultSortDirection, RISK_SORT_KEYS, RISK_TREAT_STRATEGIES, RISK_STATUSES, CONTROL_VERIFY_RESULTS, CONTROL_STATUSES, REMEDIATION_STATUSES, FINDING_STATUSES, THREAT_STATUSES, CANDIDATE_SEVERITIES, candidateSeverityValid, assetElementIds, publishBlocked, statusChipClass, riskAcceptReasonValid } from "../lib/copy";
import type { RiskSortKey, SortDirection } from "../lib/copy";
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
import { applyArchitectureImportAccept, ARCHITECTURE_IMPORT_HINT } from "../lib/import-accept";
import AgentPanel from "./workspace/AgentPanel";
import { CollaboratorsStrip, signalCollabEdit, useCollabPresence } from "./workspace/CollabPresence";
import type { PresenceEvent } from "../api";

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
  { id: "requirements", label: "Requirements" },
  { id: "findings", label: "Findings" },
  { id: "remediation", label: "Remediation" },
  { id: "assets", label: "Assets", breakBefore: true },
  { id: "runs", label: "Runs", overflow: true },
  { id: "revisions", label: "Revisions", overflow: true },
  { id: "evidence", label: "Evidence", overflow: true },
  { id: "libraries", label: "Libraries", overflow: true },
  { id: "reports", label: "Reports", overflow: true },
  { id: "attack", label: "ATT&CK", overflow: true },
  { id: "agent", label: "Agent", overflow: true },
  { id: "activity", label: "Activity", overflow: true },
  { id: "audit", label: "Audit", overflow: true },
];
const PINNED_TABS = TABS.filter((item) => !item.overflow);
const OVERFLOW_TABS = TABS.filter((item) => item.overflow);

export default function WorkspacePage({ user }: { user: AuthUser }) {
  const { modelId = "" } = useParams();
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const collabRoster = useCollabPresence(modelId, user);
  const tab = useUi((s) => s.tab);
  const setTab = useUi((s) => s.setTab);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const overflowTab = OVERFLOW_TABS.find((item) => item.id === tab);
  const toast = useUi((s) => s.toast);
  const setExtraCommands = useUi((s) => s.setExtraCommands);
  const setIssues = useUi((s) => s.setIssues);
  /** The validation summary is dismissible; the next run brings it back. */
  const [issueStrip, setIssueStrip] = useState(false);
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
      setIssueStrip(true);
      const errors = data.issues.filter((i) => i.level === "error");
      toast(
        errors.length === 0 ? "Model is valid to analyze" : `${errors.length} validation errors`,
        errors.length === 0 ? "ok" : "warn",
      );
    },
    onError: (err: Error) => {
      // Nothing new was validated, so a dismissed summary stays dismissed.
      setIssueStrip(false);
      toast(err.message, "error");
    },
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      if (tab !== "canvas") setTab("candidates");
      toast(tab === "canvas" ? "Analysis finished. Marks updated on the diagram." : "Analysis finished");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Example architecture loaded");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const downloadDiagram = useMutation({
    mutationFn: (format: "svg" | "png") => client.downloadDiagram(modelId, format),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const importFile = useMutation({
    mutationFn: (content: string) => client.importModel(modelId, content),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      signalCollabEdit(modelId, user);
      toast("Import draft ready to review");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  // The release policy's numeric floor is written in the active model's own scoring units, so the
  // form has to know which method scored the risks it is judging.
  const gateRiskModels = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const activeRiskMethod = useMemo(
    () => parseRiskModel(gateRiskModels.data).method,
    [gateRiskModels.data],
  );
  // `mutate` is stable across renders, so the callback only changes when the command palette
  // genuinely needs to re-register. Without this the effect below would re-run on every render.
  const importFileRun = importFile.mutate;
  const pickImportFile = useCallback(() => {
    const input = document.createElement("input");
    input.type = "file";
    // Extensionless names (Dockerfile) cannot be listed in accept; leave it open.
    applyArchitectureImportAccept(input);
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return;
      void file.text().then(
        (content) => importFileRun(content),
        (err: Error) => toast(err.message, "error"),
      );
    };
    input.click();
  }, [importFileRun, toast]);
  const lock = useMutation({
    mutationFn: () => (model.data?.architecture_locked ? client.unlock(modelId) : client.lock(modelId)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      signalCollabEdit(modelId, user);
      toast(model.data?.architecture_locked ? "Architecture unlocked" : "Architecture locked");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const applyTemplate = useMutation({
    mutationFn: (templateId: string) => client.applyTemplate(modelId, templateId),
    onSuccess: (_data, templateId) => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast(`Template ${templateId} applied`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const templates = useQuery({ queryKey: ["templates"], queryFn: () => client.templates() });
  const step = nextTransition(String(model.data?.status ?? "draft"));
  const publishBlock = publishBlocked(step?.next, validate.data?.issues);
  const transition = useMutation({
    mutationFn: (status: string) => client.transition(modelId, status),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["model", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Model status updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const locked = Boolean(model.data?.architecture_locked);
  const modelStatus = String(model.data?.status ?? "draft");
  // The gate answers for every lifecycle state, and each state reads it differently: advice while
  // drafting or reviewing, the release decision once approved, and drift once published. Only an
  // archived model is not asked.
  const releaseGate = useQuery({
    queryKey: ["release-gate", modelId, modelStatus],
    queryFn: () => client.releaseGate(modelId),
    enabled: Boolean(model.data) && modelStatus !== "archived",
    retry: false,
  });
  const gateBadge = releaseGateBadge(modelStatus, releaseGate.data);
  // Only the publish step is disabled by the gate; the earlier transitions are never held back by
  // items that would block publishing later.
  const gateBlock = modelStatus === "approved" && releaseGate.data && !releaseGate.data.allowed
    ? `Release gate blocked — ${releaseGate.data.blockers.map((b) => b.detail).join("; ")}`
    : null;
  const publishBlockMessage = publishBlock ?? gateBlock;
  // A blocker names the record it is about, so it is opened rather than searched for: the chip
  // lists them and each one jumps to the tab that holds it with the row selected.
  const openBlocker = (subjectId: string, code: string) => {
    const target = gateBlockerTarget(code);
    if (!target) return;
    setSelectedId(subjectId);
    setTab(target.tab as WorkspaceTab);
  };
  // Advisory: the workspace moved on since the analysis, which is a reason to model again.
  // The release policy lives under More → Runs; the readiness badge links straight to it.
  const [gatePolicyFocus, setGatePolicyFocus] = useState(0);
  const openReleasePolicy = () => {
    setTab("runs");
    setGatePolicyFocus((n) => n + 1);
  };
  useEffect(() => {
    if (gatePolicyFocus === 0 || tab !== "runs") return;
    const panel = document.getElementById("gate-policy");
    if (!panel) return;
    panel.scrollIntoView({ block: "start" });
    panel.setAttribute("tabindex", "-1");
    panel.focus({ preventScroll: true });
  }, [gatePolicyFocus, tab]);
  const remodel = useQuery({
    queryKey: ["remodel-signals", modelId],
    queryFn: () => client.remodelSignals(modelId),
    enabled: Boolean(model.data),
    retry: false,
  });
  const remodelSignals = remodel.data?.signals ?? [];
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
      { id: "import", label: "Import architecture / code-assist draft (" + ARCHITECTURE_IMPORT_HINT + ")", run: pickImportFile },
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
        <ImportDraftPanel modelId={modelId} user={user} />
        {validate.data && issueStrip && (
          <IssueStrip issues={validate.data.issues} onClose={() => setIssueStrip(false)} />
        )}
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
                  disabled={transition.isPending || Boolean(publishBlockMessage)}
                  title={publishBlockMessage ?? undefined}
                >
                  {step.label}
                </button>
              )}
              {gateBadge.visible && releaseGate.data && (
                <DropdownMenu.Root>
                  <DropdownMenu.Trigger asChild>
                    <button
                      className={`${gateBadge.className} chip-button`}
                      type="button"
                      role="status"
                      title={gateBadge.summary}
                      aria-label={`Release readiness: ${gateBadge.label}`}
                      data-release-readiness={gateBadge.tone}
                    >
                      {gateBadge.label}
                    </button>
                  </DropdownMenu.Trigger>
                  <DropdownMenu.Portal>
                    <DropdownMenu.Content className="menu" align="start" sideOffset={6}>
                      <DropdownMenu.Label className="menu-item kicker">{gateBadge.summary}</DropdownMenu.Label>
                      {gateBadge.blocked && releaseGate.data.blockers.map((blocker, index) => {
                        const target = gateBlockerTarget(blocker.code);
                        return (
                          <DropdownMenu.Item
                            key={`${blocker.code}-${blocker.subject_id}-${index}`}
                            className="menu-item"
                            onSelect={() => openBlocker(blocker.subject_id, blocker.code)}
                          >
                            <span className="stack-sm">
                              <span className="kicker">
                                {target
                                  ? `Open in ${target.label}`
                                  : String(blocker.code)}
                              </span>
                              <span>{blocker.detail}</span>
                            </span>
                          </DropdownMenu.Item>
                        );
                      })}
                      <DropdownMenu.Separator />
                      <DropdownMenu.Item className="menu-item" onSelect={() => openReleasePolicy()}>
                        <span className="stack-sm">
                          <span>Release policy</span>
                          <span className="kicker">Open the bar this model&apos;s release has to clear</span>
                        </span>
                      </DropdownMenu.Item>
                    </DropdownMenu.Content>
                  </DropdownMenu.Portal>
                </DropdownMenu.Root>
              )}
              {remodelSignals.length > 0 && (
                <span
                  className="chip chip-warning"
                  role="status"
                  title={`Since the last analysis: ${remodelSignals.map((s) => s.detail).join("; ")}`}
                >
                  Re-model recommended ({remodelSignals.length})
                </span>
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
                  (err: Error) => toast(err.message, "error"),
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
                  <GatePolicyPanel modelId={modelId} method={activeRiskMethod} />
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
          <Tabs.Content className="workspace-panel" value="requirements">
            <SecurityRequirements modelId={modelId} />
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
          <Tabs.Content className="workspace-panel" value="agent">
            <AgentPanel modelId={modelId} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="activity">
            <Activity modelId={modelId} user={user} roster={collabRoster} />
          </Tabs.Content>
          <Tabs.Content className="workspace-panel" value="audit">
            <Audit modelId={modelId} />
          </Tabs.Content>
        </Tabs.Root>
      </div>
    </Shell>
  );
}

function ImportDraftPanel({ modelId, user }: { modelId: string; user: AuthUser }) {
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      signalCollabEdit(modelId, user);
      toast("Architecture committed from import");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const discard = useMutation({
    mutationFn: () => client.discardImportDraft(modelId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["import-draft", modelId] });
      toast("Import draft discarded");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
            {commit.isPending ? "Committing…" : "Commit architecture"}
          </button>
          <button className="btn" type="button" disabled={busy} onClick={() => discard.mutate()}>
            {discard.isPending ? "Discarding…" : "Discard draft"}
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

function IssueStrip({ issues, onClose }: { issues: Issue[]; onClose: () => void }) {
  const setTab = useUi((s) => s.setTab);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const close = (
    <button
      className="issue-strip-close"
      type="button"
      aria-label="Dismiss validation summary"
      title="Dismiss"
      onClick={onClose}
    >
      ×
    </button>
  );
  if (issues.length === 0) {
    return (
      <div className="kicker issue-strip">
        <span>Validation passed. The model can be analyzed.</span>
        {close}
      </div>
    );
  }
  return (
    <div className="kicker issue-strip issue-strip-row">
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
      {close}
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
      <div className="stack">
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

function exceptionHasExpired(expiresAt: unknown): boolean {
  if (typeof expiresAt !== "string") return false;
  const raw = expiresAt.trim();
  if (!raw) return false;
  const now = new Date();
  if (raw.length === 10) return raw < now.toISOString().slice(0, 10);
  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) return raw <= now.toISOString();
  return parsed <= now.getTime();
}

function RuleExceptions({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const [ruleId, setRuleId] = useState("");
  const [reason, setReason] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [editing, setEditing] = useState<{ id: string; ruleId: string } | null>(null);
  const q = useQuery({
    queryKey: ["rule-exceptions", modelId],
    queryFn: () => client.ruleExceptions(modelId),
  });
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById(`exception-${selectedId}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, q.data]);
  const resetForm = () => {
    setRuleId("");
    setReason("");
    setExpiresAt("");
    setEditing(null);
  };
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["rule-exceptions", modelId] });
    void qc.invalidateQueries({ queryKey: ["analysis-runs", modelId] });
    void qc.invalidateQueries({ queryKey: ["release-gate"] });
  };
  const create = useMutation({
    mutationFn: () =>
      client.createRuleException(modelId, {
        rule_id: ruleId.trim(),
        reason: reason.trim(),
        expires_at: expiresAt.trim() || undefined,
      }),
    onSuccess: () => {
      resetForm();
      refresh();
      toast("Rule exception recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const update = useMutation({
    mutationFn: (id: string) =>
      client.updateRuleException(id, {
        reason: reason.trim(),
        expires_at: expiresAt.trim() || null,
      }),
    onSuccess: () => {
      resetForm();
      refresh();
      toast("Rule exception updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteRuleException(id),
    onSuccess: (_, id) => {
      if (editing?.id === id) resetForm();
      void qc.invalidateQueries({ queryKey: ["rule-exceptions", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Rule exception removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const busy = create.isPending || update.isPending;
  const canSubmit = Boolean(reason.trim()) && (editing ? true : Boolean(ruleId.trim()));
  return (
    <section className="section-block">
      <div className="kicker">Rule exceptions</div>
      <p className="muted section-lead">
        An active exception keeps Analyze from opening new candidates for that rule on this model. Existing pending rows stay until review. An expired timestamp no longer skips the rule.
        {editing ? ` Editing the exception for ${editing.ruleId}. Clear the expiry to make it never expire.` : ""}
      </p>
      <div className="row">
        <input className="search filter-input"
          value={editing ? editing.ruleId : ruleId}
          onChange={(e) => setRuleId(e.target.value)}
          aria-label="Rule exception id"
          placeholder="rule id"
          disabled={Boolean(editing)}
        />
        <input className="search filter-input"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          aria-label="Rule exception reason"
          placeholder="Why this rule should not fire"
        />
        <input className="search filter-input"
          value={expiresAt}
          onChange={(e) => setExpiresAt(e.target.value)}
          aria-label="Rule exception expires"
          placeholder="YYYY-MM-DD, RFC3339, or blank (never expires)"
        />
        <button
          className="btn"
          type="button"
          disabled={busy || !canSubmit}
          onClick={() => (editing ? update.mutate(editing.id) : create.mutate())}
        >
          {editing ? "Save exception" : "Record exception"}
        </button>
        {editing && (
          <button className="btn" type="button" onClick={resetForm}>
            Cancel edit
          </button>
        )}
      </div>
      {(q.data ?? []).length > 0 && (
        <ul className="stack section-list">
          {(q.data ?? []).map((row) => {
            const expired = exceptionHasExpired(row.expires_at);
            return (
              <li
                key={String(row.id)}
                id={`exception-${String(row.id)}`}
                className="row row-between"
                data-selected={selectedId === String(row.id) ? "true" : undefined}
              >
                <span>
                  <strong>{String(row.rule_id)}</strong>
                  {" — "}
                  {String(row.reason)}
                  {row.expires_at
                    ? expired
                      ? ` — expired ${String(row.expires_at)} (no longer skips the rule)`
                      : ` — expires ${String(row.expires_at)}`
                    : ""}
                </span>
                <span className="row">
                  <button
                    className="btn"
                    type="button"
                    aria-label={`Edit exception ${String(row.rule_id)}`}
                    onClick={() => {
                      setEditing({ id: String(row.id), ruleId: String(row.rule_id) });
                      setRuleId(String(row.rule_id));
                      setReason(String(row.reason ?? ""));
                      setExpiresAt(row.expires_at ? String(row.expires_at) : "");
                    }}
                  >
                    Edit exception
                  </button>
                  <button className="btn btn-danger" type="button" onClick={() => remove.mutate(String(row.id))}>
                    Remove exception
                  </button>
                </span>
              </li>
            );
          })}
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
  const [suppressExpires, setSuppressExpires] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [severity, setSeverity] = useState("medium");
  const [assignee, setAssignee] = useState("");
  const q = useQuery({ queryKey: ["candidates", modelId], queryFn: () => client.candidates(modelId) });
  const act = useMutation({
    mutationFn: ({
      id,
      action,
      reason,
      expires_at,
    }: {
      id: string;
      action: "accept" | "reject" | "suppress";
      reason?: string;
      expires_at?: string;
    }) => {
      if (action === "accept") return client.accept(id);
      if (action === "reject") return client.reject(id, reason ?? "");
      return client.suppress(id, reason ?? "", expires_at);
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setReason("");
      setSuppressExpires("");
      if (vars.action === "accept") {
        const threats = await client.threats(modelId);
        qc.setQueryData(["threats", modelId], threats);
        const created = acceptedThreatForCandidate(vars.id, threats);
        if (created) setSelectedId(String(created.id));
        setTab("threats");
      }
      toast(vars.action === "accept" ? "Candidate accepted as a threat" : `Candidate ${vars.action}ed`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const patch = useMutation({
    mutationFn: ({ id, severity, assignee }: { id: string; severity: string; assignee: string }) =>
      client.patchCandidate(id, { severity, assignee }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["candidates", modelId] });
      void qc.invalidateQueries({ queryKey: ["candidates-inbox"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Candidate updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const bulk = useMutation({
    mutationFn: ({
      action,
      ids,
      reason,
      expires_at,
    }: {
      action: "accept" | "reject" | "suppress";
      ids: string[];
      reason?: string;
      expires_at?: string;
    }) => client.bulkReview(action, ids, reason, expires_at),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setReason("");
      setSuppressExpires("");
      setPicked([]);
      if (vars.action === "accept") setTab("threats");
      toast(`Reviewed ${vars.ids.length} candidates`);
    },
    onError: (err: Error) => toast(err.message, "error"),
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
    act.mutate({
      id: selected.id,
      action,
      reason: reason.trim() || undefined,
      expires_at: action === "suppress" ? suppressExpires.trim() || undefined : undefined,
    });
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
    bulk.mutate({
      action,
      ids,
      reason: reason.trim() || undefined,
      expires_at: action === "suppress" ? suppressExpires.trim() || undefined : undefined,
    });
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
      <div className="page">
        <input
          className="search filter-input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by title, rule, or severity"
          aria-label="Filter candidates"
        />
        <RuleExceptions modelId={modelId} />
        {pending.length > 0 && (
          <div className="row section-list">
            <button className="btn btn-primary" type="button" disabled={busy} onClick={() => bulkReview("accept")}>
              Accept selected
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => bulkReview("reject")}>
              Bulk reject
            </button>
            <button className="btn" type="button" disabled={busy} onClick={() => bulkReview("suppress")}>
              Bulk suppress
            </button>
            <span className="kicker" aria-live="polite">
              {picked.filter((id) => pending.some((row) => row.id === id)).length} selected
            </span>
          </div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">
                  <input
                    type="checkbox"
                    aria-label="Select all pending candidates"
                    checked={allPendingPicked}
                    disabled={pending.length === 0}
                    onChange={(e) => setPicked(e.target.checked ? pending.map((row) => row.id) : [])}
                  />
                </th>
                <th scope="col">Candidate</th>
                <th scope="col">Rule</th>
                <th scope="col">Severity</th>
                <th scope="col">Assignee</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={6} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading candidates…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && rows.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty-row">
                    No candidates. Draw architecture, then run Analyze.
                  </td>
                </tr>
              )}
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
            <h3 className="display panel-title">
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
                {suppressionExpiryShown(selected.status)
                  ? suppressionExpirySuffix(selected.suppression_expires_at)
                  : null}
              </p>
            ) : null}
            {!selected.suppression_reason &&
            selected.suppression_expires_at &&
            suppressionExpiryShown(selected.status) ? (
              <p className="kicker">{suppressionExpiryLine(selected.suppression_expires_at)}</p>
            ) : null}
            {selected.status === "candidate" && (
              <>
                <div className="note review-outcome" role="note">
                  <strong>Review decision</strong>
                  <span>
                    Accepting creates a formal threat, scenario, risk, finding, remediation task, and supporting
                    evidence. Reject and suppress keep this as a reviewed candidate; both require your reason.
                  </span>
                </div>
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
                <label className="field">
                  <span className="kicker">Suppression expires</span>
                  <input
                    className="search filter-input"
                    value={suppressExpires}
                    onChange={(e) => setSuppressExpires(e.target.value)}
                    aria-label="Suppression expires"
                    placeholder="YYYY-MM-DD or blank (never expires)"
                  />
                </label>
                <div className="row">
                  <button className="btn btn-primary" onClick={() => review("accept")} disabled={busy}>
                    Accept and create work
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
  const requirements = useQuery({
    queryKey: ["security-requirements", modelId],
    queryFn: () => client.securityRequirements(modelId),
  });
  const findings = useQuery({ queryKey: ["findings", modelId], queryFn: () => client.findings(modelId) });
  const remediations = useQuery({ queryKey: ["remediation", modelId], queryFn: () => client.remediation(modelId) });
  const evidence = useQuery({ queryKey: ["evidence", modelId], queryFn: () => client.evidence(modelId) });
  return {
    threats: threats.data ?? [],
    scenarios: scenarios.data ?? [],
    risks: risks.data ?? [],
    controls: controls.data ?? [],
    requirements: requirements.data ?? [],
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Evidence recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      if (kind === "remediation") {
        void qc.invalidateQueries({ queryKey: ["dashboard"] });
      }
      setSelectedId("");
      toast(`${kind} removed`);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  if (!selected) {
    return (
      <aside className="inspector" aria-label={`${kind} details`}>
        <div className="empty">{empty}</div>
      </aside>
    );
  }
  const title = String(selected.title ?? selected.control_id ?? selected.id);
  const status = String(selected.status ?? "");
  const score = Number(selected.final_score);
  // The band is computed by the server against the active risk model; only a non-risk row
  // falls back to whatever severity it carries.
  const severity =
    kind === "risk" ? String(selected.level ?? "") : String(selected.severity ?? "");
  const scoreLabel = kind === "risk" && Number.isFinite(score) ? String(score) : "";
  const stride = String(selected.stride ?? "");
  const actor = String(selected.actor ?? "");
  const scenarioLabel = kind === "risk" ? scenarioTitleForRisk(selected, catalog.scenarios) : null;
  const evidence = evidenceLines(kind, selected, catalog);
  const expiredOn =
    kind === "risk" ? expiredAcceptanceDate(status, selected.accept_expires_at) : null;
  const chain = chainFor(kind, selected, catalog);
  const focusIds = affectedIdsForRecord(selected, catalog);
  return (
    <aside className="inspector">
      <div className="kicker">{kind}</div>
      <h3 className="display panel-title">
        {title}
      </h3>
      <div className="row">
        {severity ? <span className={`chip chip-${severity}`}>{scoreLabel || severity}</span> : null}
        {status ? (
          <span className="chip">
            {expiredOn ? `accepted (expired ${expiredOn})` : prettyStatus(status)}
          </span>
        ) : null}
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
        className="btn btn-primary"
        type="button"
        disabled={addEvidence.isPending || !note.trim()}
        onClick={() => addEvidence.mutate()}
      >
        {addEvidence.isPending ? "Saving…" : "Save evidence"}
      </button>
      {actions}
      <div className="row">
        <button
          className="btn btn-danger"
          type="button"
          disabled={removeRecord.isPending}
          onClick={() => removeRecord.mutate(String(selected.id))}
          aria-label={`Remove ${kind}`}
        >
          {removeRecord.isPending ? "Removing…" : `Remove ${kind}`}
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
      </div>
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
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const coverage = useQuery({
    queryKey: ["attack-coverage", modelId],
    queryFn: () => client.attackCoverage(modelId),
  });
  const paths = useQuery({
    queryKey: ["attack-paths", modelId],
    queryFn: () => client.attackPaths(modelId),
  });
  const pathKeys = useMemo(
    () => pathTechniqueSet(paths.data?.paths ?? [], selectedPathId),
    [paths.data, selectedPathId],
  );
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
    onError: (err: Error) => toast(err.message, "error"),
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
        <div className="row row-between toolbar-end">
          <div>
            <h2 className="display panel-title">
              ATT&amp;CK coverage
            </h2>
            <p className="kicker">
              Enterprise {coverage.data?.spec_version ?? "…"} · coverage matrix plus reasoned attack paths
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
        <div className="attack-paths">
          <h3 className="display subpanel-title">Attack paths</h3>
          {paths.isLoading && <div className="busy" role="status" aria-busy="true">Reasoning paths…</div>}
          {paths.isError && (
            <QueryError
              message={(paths.error as Error).message}
              onRetry={() => void paths.refetch()}
            />
          )}
          <ul className="attack-path-list">
            {(paths.data?.paths ?? []).map((path) => (
              <li key={path.id}>
                <button
                  type="button"
                  className={selectedPathId === path.id ? "btn btn-primary" : "btn"}
                  onClick={() =>
                    setSelectedPathId((cur) => (cur === path.id ? null : path.id))
                  }
                >
                  {path.summary}
                </button>
                <span className="kicker">
                  {path.technique_keys.join(", ") || "no techniques"}
                  {path.crosses_trust_boundary ? " · crosses trust boundary" : ""}
                </span>
              </li>
            ))}
            {!paths.isLoading && (paths.data?.paths?.length ?? 0) === 0 && (
              <li className="kicker">No entry→asset paths on this architecture yet.</li>
            )}
          </ul>
        </div>
        {coverage.isLoading && <div className="busy" role="status" aria-busy="true">Loading ATT&amp;CK matrix…</div>}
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
                    className={cellClassWithPath(technique.status, technique.key, pathKeys)}
                    disabled={technique.status === "none" && !pathKeys.has(technique.key)}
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
                      className={`${cellClassWithPath(sub.status, sub.key, pathKeys)} attack-cell-sub`}
                      disabled={sub.status === "none" && !pathKeys.has(sub.key)}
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

/// Architecture elements picked by name for a threat, the same checkbox list the requirement
/// editor uses, instead of typing raw element ids.
function ThreatElementPicker({
  label,
  elements,
  selected,
  onChange,
  hint,
}: {
  label: string;
  elements: Array<{ id: string; name: string }>;
  selected: string[];
  onChange: (next: string[]) => void;
  hint?: string;
}) {
  return (
    <div className="stack-sm">
      <span className="kicker">Architecture elements</span>
      {hint ? <span className="muted">{hint}</span> : null}
      {elements.length === 0 ? (
        <p className="kicker">No architecture elements in this model yet.</p>
      ) : (
        <div className="row-sm" role="group" aria-label={label}>
          {elements.map((el) => (
            <label key={el.id} className="check">
              <input
                type="checkbox"
                checked={selected.includes(el.id)}
                onChange={() => onChange(toggleElementId(selected, el.id))}
              />
              {el.name}
            </label>
          ))}
        </div>
      )}
    </div>
  );
}

function DomainWork({ modelId, kind, empty }: { modelId: string; kind: "threat" | "scenario"; empty: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setTab = useUi((s) => s.setTab);
  const rememberedCanvasSelection = useUi((s) => s.canvasSelectionIds);
  const canvasSelectionModelId = useUi((s) => s.canvasSelectionModelId);
  const canvasSelectionIds = canvasSelectionForModel(
    rememberedCanvasSelection,
    canvasSelectionModelId,
    modelId,
  );
  const threatHandoff = useUi((s) => s.threatHandoff);
  const setThreatHandoff = useUi((s) => s.setThreatHandoff);
  const [filter, setFilter] = useState("");
  const selectedId = useUi((s) => s.selectedId);
  const queryKey = kind === "threat" ? "threats" : "scenarios";
  const loader = kind === "threat" ? client.threats : client.scenarios;
  const q = useQuery({ queryKey: [queryKey, modelId], queryFn: () => loader(modelId) });
  const catalog = useWorkCatalog(modelId);
  const architecture = useQuery({
    queryKey: ["architecture", modelId],
    queryFn: () => client.architecture(modelId),
  });
  // Keyed on the element list itself, so a background refetch that returns the same elements
  // keeps the same options instead of re-seeding the threat detail.
  const elementOptionsKey = JSON.stringify(
    (architecture.data?.elements ?? []).map((el) => [el.id, el.name]),
  );
  const elementOptions = useMemo(
    () =>
      (JSON.parse(elementOptionsKey) as Array<[string, string]>).map(([id, name]) => ({ id, name })),
    [elementOptionsKey],
  );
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
  // null means "not touched yet", so the picker follows the canvas selection until the analyst
  // changes it; after a threat is recorded it goes back to following the canvas.
  const [newThreatElements, setNewThreatElements] = useState<string[] | null>(null);
  const newThreatPicked =
    newThreatElements ?? defaultElementSelection(canvasSelectionIds, elementOptions);
  const [threatElements, setThreatElements] = useState<string[]>([]);
  // How many of the selected threat's stored element links no longer exist in this model.
  const [threatElementsPruned, setThreatElementsPruned] = useState(0);
  // A picker the analyst changed in one model must not carry that model's element ids into the
  // next model opened in the same workspace.
  useEffect(() => {
    setNewThreatElements(null);
  }, [modelId]);
  const taxonomyCatalog = useQuery({
    queryKey: ["taxonomy"],
    queryFn: () => client.taxonomy(),
    enabled: kind === "threat",
  });
  // Seeded from a projection rather than the row object so a list refetch cannot discard edits.
  const threatEdit = useRecordSnapshot(
    selected,
    `${selected?.id ?? ""}|${selected?.status ?? ""}|${selected?.taxonomy_json ?? ""}|${JSON.stringify(selected?.taxonomy ?? null)}|${selected?.affected_element_ids_json ?? ""}`,
  );
  useEffect(() => {
    if (kind !== "threat" || !threatEdit) return;
    const next = String(threatEdit.status ?? "open");
    if ((THREAT_STATUSES as readonly string[]).includes(next)) {
      setThreatStatus(next as (typeof THREAT_STATUSES)[number]);
    }
    setThreatTaxonomy(parseTaxonomy(threatEdit));
  }, [kind, threatEdit]);
  // Element links are pruned separately, so an architecture refetch never resets unsaved
  // status or taxonomy edits on the selected threat.
  useEffect(() => {
    if (kind !== "threat" || !threatEdit) return;
    const stored = threatElementIds(threatEdit.affected_element_ids_json);
    // Until the architecture is loaded there is no list of live elements to compare against.
    if (!architecture.isSuccess) {
      setThreatElements(stored);
      setThreatElementsPruned(0);
      return;
    }
    const { kept, pruned } = pruneMissingElementIds(stored, elementOptions);
    setThreatElements(kept);
    setThreatElementsPruned(pruned.length);
  }, [kind, threatEdit, architecture.isSuccess, elementOptionsKey, elementOptions]);
  // "Add scenario" on a threat detail opens this form with that threat already chosen.
  useEffect(() => {
    if (kind !== "scenario" || !threatHandoff || threatHandoff.target !== "scenario") return;
    setNewScenarioThreat(threatHandoff.threatId);
    setThreatHandoff(null);
  }, [kind, threatHandoff, setThreatHandoff]);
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
      client.patchThreat(id, {
        status: threatStatus,
        taxonomy: threatTaxonomy,
        // Drop links to elements that were deleted after the threat was linked to them; the
        // server refuses the whole patch for an unknown element.
        affected_element_ids: architecture.isSuccess
          ? pruneMissingElementIds(threatElements, elementOptions).kept
          : threatElements,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setThreatElementsPruned(0);
      toast("Threat updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Scenario updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      setNewScenarioTitle("");
      setNewScenarioActor("");
      setSelectedId(String(row.id));
      toast("Scenario added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const addManualThreat = useMutation({
    mutationFn: () =>
      client.createThreat(modelId, {
        title: newThreatTitle.trim(),
        description: newThreatDescription.trim() || undefined,
        severity: newThreatSeverity,
        stride: newThreatStride.trim() || undefined,
        affected_element_ids: newThreatPicked,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setNewThreatTitle("");
      setNewThreatDescription("");
      setNewThreatStride("");
      setNewThreatElements(null);
      setSelectedId(String(row.id));
      toast("Threat recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }

  return (
    <div className="workspace-body">
      <div className="page">
        <input
          className="search filter-input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={kind === "threat" ? "Filter threats" : "Filter scenarios"}
          aria-label={kind === "threat" ? "Filter threats" : "Filter scenarios"}
        />
        {kind === "threat" ? (
          <form
            className="row toolbar toolbar-end"
            onSubmit={(e) => {
              e.preventDefault();
              if (!newThreatTitle.trim()) {
                toast("Threat title is required");
                return;
              }
              addManualThreat.mutate();
            }}
          >
            <label className="field-tight field-uniform" data-width="lg">
              <span className="kicker">Record a threat the rules did not find</span>
              <input
                aria-label="New threat title"
                value={newThreatTitle}
                onChange={(e) => setNewThreatTitle(e.target.value)}
                placeholder="What can go wrong"
                className="field-lg"
              />
            </label>
            <label className="field-tight field-uniform" data-width="sm">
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
            <label className="field-tight field-uniform" data-width="sm">
              <span className="kicker">STRIDE</span>
              <input
                aria-label="New threat stride"
                value={newThreatStride}
                onChange={(e) => setNewThreatStride(e.target.value)}
                placeholder="optional"
              />
            </label>
            <label className="field-tight field-uniform" data-width="lg">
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
        {kind === "threat" ? (
          <div className="toolbar element-picker-row">
            <ThreatElementPicker
              label="Architecture elements for the new threat"
              elements={elementOptions}
              selected={newThreatPicked}
              onChange={setNewThreatElements}
              hint="Starts from the elements selected on the canvas."
            />
          </div>
        ) : null}
        {kind === "scenario" ? (
          <form
            className="row toolbar toolbar-end"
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
            <label className="field-tight field-uniform" data-width="md">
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
            <label className="field-tight field-uniform" data-width="lg">
              <span className="kicker">Title</span>
              <input
                aria-label="New scenario title"
                value={newScenarioTitle}
                onChange={(e) => setNewScenarioTitle(e.target.value)}
                placeholder="How the threat happens"
              />
            </label>
            <label className="field-tight field-uniform" data-width="sm">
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
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{kind === "threat" ? "Threat" : "Scenario"}</th>
                {kind === "scenario" ? <th scope="col">Actor</th> : <th scope="col">Severity</th>}
                {kind === "threat" ? <th scope="col">STRIDE</th> : null}
                {kind === "threat" ? <th scope="col">Status</th> : null}
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={kind === "threat" ? 4 : 3} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && (rows.length === 0 || (q.data ?? []).length === 0) && (
                <tr>
                  <td colSpan={kind === "threat" ? 4 : 3} className="empty-row">{empty}</td>
                </tr>
              )}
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
            <div className="stack-md">
              <label className="field-tight">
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
              <div className="stack-sm">
                <span className="kicker">Taxonomy mappings</span>
                <div className="row-sm">
                  {threatTaxonomy.length === 0 && <span className="muted">None mapped</span>}
                  {threatTaxonomy.map((m) => (
                    <button
                      key={`${m.scheme}:${m.key}`}
                      type="button"
                      className="chip chip-button"
                      title={`Remove ${m.scheme}/${m.key}`}
                      aria-label={`Remove taxonomy mapping ${m.scheme}/${m.key}`}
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
                <div className="row-sm">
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
                <div className="stack-sm">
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
              <ThreatElementPicker
                label="Architecture elements for this threat"
                elements={elementOptions}
                selected={threatElements}
                onChange={setThreatElements}
                hint={
                  sameElementIds(threatElements, threatElementIds(selected.affected_element_ids_json))
                    ? undefined
                    : "Unsaved element changes; save the threat to keep them."
                }
              />
              {threatElementsPruned > 0 ? (
                <p className="kicker" role="status">
                  {threatElementsPruned === 1
                    ? "1 linked architecture element no longer exists in this model and was removed."
                    : `${threatElementsPruned} linked architecture elements no longer exist in this model and were removed.`}{" "}
                  Save the threat to keep this change.
                </p>
              ) : null}
              <button
                className="btn btn-primary"
                type="button"
                disabled={patchThreat.isPending}
                onClick={() => patchThreat.mutate(String(selected.id))}
              >
                Save threat
              </button>
              <div className="row-sm">
                <button
                  className="btn"
                  type="button"
                  onClick={() => {
                    setThreatHandoff({
                      target: "risk",
                      threatId: String(selected.id),
                      threatTitle: String(selected.title ?? ""),
                    });
                    setSelectedId(null);
                    setTab("risks");
                  }}
                >
                  Score risk for this threat
                </button>
                <button
                  className="btn"
                  type="button"
                  onClick={() => {
                    setThreatHandoff({
                      target: "scenario",
                      threatId: String(selected.id),
                      threatTitle: String(selected.title ?? ""),
                    });
                    setSelectedId(null);
                    setTab("scenarios");
                  }}
                >
                  Add scenario
                </button>
              </div>
            </div>
          ) : kind === "scenario" && selected ? (
            <form
              className="stack-md"
              onSubmit={(e) => {
                e.preventDefault();
                if (!scenarioTitle.trim()) {
                  toast("Scenario title is required");
                  return;
                }
                patchScenario.mutate(String(selected.id));
              }}
            >
              <label className="field-tight">
                <span className="kicker">Title</span>
                <input
                  className="search"
                  aria-label="Scenario title"
                  value={scenarioTitle}
                  onChange={(e) => setScenarioTitle(e.target.value)}
                />
              </label>
              <label className="field-tight">
                <span className="kicker">Actor</span>
                <input
                  className="search"
                  aria-label="Scenario actor"
                  value={scenarioActor}
                  onChange={(e) => setScenarioActor(e.target.value)}
                />
              </label>
              <label className="field-tight">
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Finding status updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const importSarif = useMutation({
    mutationFn: (content: string) => client.importSarif(modelId, content),
    onSuccess: (body) => {
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["findings-inbox"] });
      toast(
        `Imported ${body.imported} SARIF finding${body.imported === 1 ? "" : "s"} (${body.skipped} skipped, ${body.unmatched} unmatched)`,
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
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
        (err: Error) => toast(err.message, "error"),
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const setTab = useUi((s) => s.setTab);
  const setRemediationHandoff = useUi((s) => s.setRemediationHandoff);
  // Opens the Remediation tab with this finding already chosen in its Add task toolbar, so the
  // analyst can set an assignee and due date before creating, or review the finding's tasks.
  const viewInRemediation = (finding: Record<string, unknown>) => {
    setRemediationHandoff({
      findingId: String(finding.id),
      title: defaultRemediationTitle(finding.title),
    });
    setSelectedId(null);
    setTab("remediation");
  };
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page">
        <div className="row toolbar">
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
                <th scope="col">Finding</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
                <th scope="col">Source</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={4} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading findings…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && (rows.length === 0 || (q.data ?? []).length === 0) && (
                <tr>
                  <td colSpan={4} className="empty-row">Findings come from accepted threats or SARIF import.</td>
                </tr>
              )}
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
            <div className="stack-md">
              <p className="kicker">
                Source {prettyStatus(String(selected.source ?? ""))}
                {selected.fingerprint ? ` · ${String(selected.fingerprint).slice(0, 12)}` : ""}
              </p>
              <label className="field-tight">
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
              <button className="btn" type="button" onClick={() => viewInRemediation(selected)}>
                View in Remediation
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
    onError: (err: Error) => toast(err.message, "error"),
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

/// The bar this model's release has to clear. It is stored on the model, so editing it here is what
/// the gate endpoint and the publish transition both judge by — no query string involved.
function GatePolicyPanel({ modelId, method }: { modelId: string; method: RiskMethod }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const [editing, setEditing] = useState(false);
  const stored = useQuery({
    queryKey: ["gate-policy", modelId],
    queryFn: () => client.gatePolicy(modelId),
  });
  const policy = parseGatePolicy(stored.data?.policy);
  const [draft, setDraft] = useState<GatePolicy>(policy);
  useEffect(() => {
    setDraft(policy);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stored.data]);
  const save = useMutation({
    mutationFn: (next: GatePolicy | null) =>
      client.putGatePolicy(modelId, next === null ? null : { ...next }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["gate-policy", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setEditing(false);
      toast("Release policy saved");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const update = (patch: Partial<GatePolicy>) => setDraft({ ...draft, ...patch });
  const scoreText = draft.fail_on_risk_score === null ? "" : String(draft.fail_on_risk_score);
  return (
    <div className="analysis-policy" id="gate-policy">
      <p className="kicker">
        What blocks this model&apos;s release. The gate endpoint and the publish transition judge the
        same stored policy; {stored.data?.is_custom ? "this model stores its own" : "the platform defaults are in force"}.
      </p>
      <p className="kicker">{gatePolicySummary(policy)}</p>
      <div className="row">
        <button className="btn" type="button" onClick={() => setEditing((prev) => !prev)}>
          {editing ? "Close policy" : "Edit policy"}
        </button>
        {stored.data?.is_custom ? (
          <button
            className="btn"
            type="button"
            disabled={save.isPending}
            onClick={() => save.mutate(null)}
          >
            Restore platform defaults
          </button>
        ) : null}
      </div>
      {editing ? (
        <div className="policy-row">
          <label className="field">
            <span>Block risks at</span>
            <select
              aria-label="Gate risk level"
              value={draft.fail_on_level}
              onChange={(event) => update({ fail_on_level: event.target.value })}
            >
              {GATE_SEVERITIES.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Block findings at</span>
            <select
              aria-label="Gate finding severity"
              value={draft.fail_on_finding_severity}
              onChange={(event) => update({ fail_on_finding_severity: event.target.value })}
            >
              {GATE_SEVERITIES.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{gateScoreUnit(method).label}</span>
            <input
              aria-label="Gate risk score"
              value={scoreText}
              placeholder="none"
              title={gateScoreUnit(method).hint}
              onChange={(event) => {
                const text = event.target.value.trim();
                if (!text) {
                  update({ fail_on_risk_score: null });
                  return;
                }
                const value = Number(text);
                update({
                  fail_on_risk_score: Number.isInteger(value) && value >= 0 ? value : null,
                });
              }}
            />
            <span className="kicker">{gateScoreUnit(method).hint}</span>
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={draft.require_controls_verified}
              onChange={(event) => update({ require_controls_verified: event.target.checked })}
            />
            Require every control verified
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={draft.fail_on_expired_acceptance}
              onChange={(event) => update({ fail_on_expired_acceptance: event.target.checked })}
            />
            Block expired acceptances
          </label>
          <button
            className="btn btn-primary"
            type="button"
            disabled={save.isPending}
            onClick={() => save.mutate(draft)}
          >
            Save policy
          </button>
        </div>
      ) : null}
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
      <h3 className="section-title">Latest run results</h3>
      {results.isLoading && <div className="busy" role="status" aria-busy="true">Loading run results…</div>}
      {results.isError && (
        <QueryError message={(results.error as Error).message} onRetry={() => void results.refetch()} />
      )}
      {!results.isLoading && !results.isError && rows.length === 0 && (
        <div className="empty">This run recorded no rule hits.</div>
      )}
      <ul className="explain-list">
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
      <input className="search filter-input" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter analysis runs" aria-label="Filter analysis runs" />
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Title</th>
            <th scope="col">Severity / score</th>
            <th scope="col">Status</th>
            <th scope="col"></th>
          </tr>
        </thead>
        <tbody>
          {q.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading…</span>
              </td>
            </tr>
          )}
          {!q.isLoading && (rows.length === 0 || (q.data ?? []).length === 0) && (
            <tr>
              <td colSpan={4} className="empty-row">{empty}</td>
            </tr>
          )}
          {rows.map((row) => {
            const focusIds = affectedIdsForRecord(row, catalog);
            return (
            <tr key={String(row.id)}>
              <td>{String(row.title ?? row.control_id ?? row.id)}</td>
              {/* A risk's band comes from the server against the active risk model. */}
              <td>{String(row.level ?? row.severity ?? row.final_score ?? "")}</td>
              <td>{prettyStatus(String(row.status ?? ""))}</td>
              <td className="table-actions">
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
    </div>
  );
}

function Risks({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const threatHandoff = useUi((s) => s.threatHandoff);
  const setThreatHandoff = useUi((s) => s.setThreatHandoff);
  const setControlHandoff = useUi((s) => s.setControlHandoff);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setTab = useUi((s) => s.setTab);
  const q = useQuery({ queryKey: ["risks", modelId], queryFn: () => client.risks(modelId) });
  const riskModels = useQuery({ queryKey: ["risk-models"], queryFn: client.riskModels });
  const coverage = useQuery({
    queryKey: ["treatment-coverage", modelId],
    queryFn: () => client.treatmentCoverage(modelId),
  });
  const coverageFor = (riskId: string) =>
    (coverage.data?.risks ?? []).find((row) => row.risk_id === riskId);
  const catalog = useWorkCatalog(modelId);
  // The blocking view judges by the model's own release policy, the bar the gate endpoint and
  // the publish transition use, so it lists what this model's gate would refuse over.
  const storedGatePolicy = useQuery({
    queryKey: ["gate-policy", modelId],
    queryFn: () => client.gatePolicy(modelId),
  });
  const releasePolicy = useMemo(
    () => parseGatePolicy(storedGatePolicy.data?.policy),
    [storedGatePolicy.data],
  );
  const [blockingOnly, setBlockingOnly] = useState(false);
  const [methodFilter, setMethodFilter] = useState("all");
  const [sortKey, setSortKey] = useState<RiskSortKey>("score");
  const [sortDirection, setSortDirection] = useState<SortDirection>("desc");
  // The table is the place a release decision is made, so it can be narrowed to the rows the gate
  // would refuse over, to one scoring method, and ordered by what the reader is asking about.
  // `allRows` is what the inspector walks, so a row stays selectable after a filter changes.
  const allRows = useMemo(() => q.data ?? [], [q.data]);
  const visibleRows = useMemo(
    () => filterRisks(allRows, methodFilter, blockingOnly, releasePolicy),
    [allRows, methodFilter, blockingOnly, releasePolicy],
  );
  const rows = useMemo(
    () => sortRisks(visibleRows, sortKey, sortDirection),
    [visibleRows, sortKey, sortDirection],
  );
  const methodsPresent = useMemo(() => riskMethodsPresent(allRows), [allRows]);
  const blockingCount = useMemo(() => allRows.filter((row) => riskBlocksRelease(row, releasePolicy)).length,
    [allRows, releasePolicy],
  );
  // Choosing a new key takes that key's own most useful direction, so a reader who asks for
  // "level" gets worst-first rather than A-Z of the band names. Asking for the column already in
  // order reverses it, which is what a second click on a header is expected to do.
  const chooseSortKey = (next: RiskSortKey) => {
    if (next === sortKey) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(next);
    setSortDirection(defaultSortDirection(next));
  };
  /// A column header that orders the table, so the ordering is discoverable from the column it
  /// applies to rather than only from a control above the table.
  const sortHeader = (key: RiskSortKey, label: string) => {
    const active = sortKey === key;
    return (
      <button
        type="button"
        className="sort-header"
        aria-sort={active ? (sortDirection === "asc" ? "ascending" : "descending") : "none"}
        onClick={() => chooseSortKey(key)}
      >
        {label}
        {active ? <span aria-hidden="true">{sortDirection === "asc" ? "▴" : "▾"}</span> : null}
      </button>
    );
  };
  const selected = allRows.find((row) => String(row.id) === selectedId) ?? rows[0] ?? allRows[0];
  const model = useMemo(() => parseRiskModel(riskModels.data), [riskModels.data]);
  const [strategy, setStrategy] = useState<(typeof RISK_TREAT_STRATEGIES)[number]>("mitigate");
  const [status, setStatus] = useState<(typeof RISK_STATUSES)[number]>("open");
  const [treatNotes, setTreatNotes] = useState("");
  const [acceptExpiresAt, setAcceptExpiresAt] = useState("");
  const [statusNotes, setStatusNotes] = useState("");
  const [statusAcceptExpiresAt, setStatusAcceptExpiresAt] = useState("");
  const [overrideBreakdown, setOverrideBreakdown] = useState<RiskBreakdown | null>(null);
  const [overrideReason, setOverrideReason] = useState("");
  const [rescoreModelId, setRescoreModelId] = useState("");
  const [rescoreBreakdown, setRescoreBreakdown] = useState<RiskBreakdown | null>(null);
  // Every visible model, so a risk can be scored again with one other than the active default.
  const modelChoices = useMemo(() => riskModelsById(riskModels.data), [riskModels.data]);
  const rescoreShape = modelChoices.find((choice) => choice.id === rescoreModelId)?.shape ?? model;
  const defaultRescoreModelId = useMemo(() => {
    const active = modelChoices.find((choice) => choice.shape.label === model.label);
    return active?.id ?? modelChoices[modelChoices.length - 1]?.id ?? "";
  }, [modelChoices, model.label]);
  const [newTitle, setNewTitle] = useState("");
  const [newBreakdown, setNewBreakdown] = useState<RiskBreakdown | null>(null);
  const [newScenario, setNewScenario] = useState("");
  const [newThreat, setNewThreat] = useState("");
  // "Score risk for this threat" opens this form on that threat, and names the risk after the
  // threat unless a title was already typed.
  useEffect(() => {
    if (!threatHandoff || threatHandoff.target !== "risk") return;
    setNewThreat(threatHandoff.threatId);
    setNewScenario("");
    setNewTitle((prev) => riskTitleForThreat(prev, threatHandoff.threatTitle));
    setThreatHandoff(null);
  }, [threatHandoff, setThreatHandoff]);
  const riskEdit = useRecordSnapshot(selected, `${selected?.id ?? ""}|${selected?.status ?? ""}`);
  useEffect(() => {
    if (!riskEdit) return;
    const next = String(riskEdit.status ?? "open");
    if ((RISK_STATUSES as readonly string[]).includes(next)) {
      setStatus(next as (typeof RISK_STATUSES)[number]);
    }
  }, [riskEdit]);
  // A model that changes method or shape re-seeds the new-risk form rather than leaving a
  // breakdown the active model cannot score.
  const shapeKey = `${model.method}|${model.factors.join(",")}|${model.likelihood.join(",")}|${model.impact.join(",")}`;
  useEffect(() => {
    setNewBreakdown(blankBreakdown(model));
    void shapeKey;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shapeKey]);
  // An override starts from the risk's own recorded breakdown, so saving it unchanged is a no-op
  // rather than a silent rescore.
  const recordedBreakdown = selected?.breakdown;
  const recordedKey = recordedBreakdown ? JSON.stringify(recordedBreakdown) : "";
  useEffect(() => {
    if (!recordedBreakdown) {
      setOverrideBreakdown(null);
      return;
    }
    setOverrideBreakdown(recordedBreakdown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id, recordedKey]);
  // The re-score opens on the organization's active model, which is the one a stale risk most
  // often has to be brought onto.
  useEffect(() => {
    setRescoreModelId((prev) =>
      modelChoices.some((choice) => choice.id === prev) ? prev : defaultRescoreModelId,
    );
  }, [modelChoices, defaultRescoreModelId]);
  const treat = useMutation({
    mutationFn: ({
      id,
      strategy,
      notes,
      accept_expires_at,
    }: {
      id: string;
      strategy: string;
      notes?: string;
      accept_expires_at?: string;
    }) => client.treatRisk(id, { strategy, notes, accept_expires_at }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["risk-treatments", selected?.id] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["risks-inbox"] });
      setTreatNotes("");
      setAcceptExpiresAt("");
      toast("Treatment recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const patchStatus = useMutation({
    mutationFn: (id: string) =>
      client.patchRiskStatus(id, {
        status,
        notes: statusNotes.trim() || undefined,
        accept_expires_at:
          status === "accepted" ? statusAcceptExpiresAt.trim() || undefined : undefined,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["risk-treatments", selected?.id] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["risks-inbox"] });
      setStatusNotes("");
      setStatusAcceptExpiresAt("");
      toast("Risk status updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const treatments = useQuery({
    queryKey: ["risk-treatments", selected?.id],
    queryFn: () => client.riskTreatments(String(selected?.id)),
    enabled: Boolean(selected?.id),
  });
  const rescore = useMutation({
    mutationFn: (id: string) =>
      client.rescoreRisk(id, {
        breakdown: rescoreBreakdown ?? blankBreakdown(rescoreShape),
        risk_model_id: rescoreModelId || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setRescoreBreakdown(null);
      const cleared = row["cleared_override_reason"];
      toast(
        cleared
          ? "Risk scored again; the previous override was discarded because it belonged to another method"
          : "Risk scored again; the first score is kept as history",
      );
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const create = useMutation({
    mutationFn: () =>
      client.createRisk(modelId, {
        title: newTitle.trim(),
        breakdown: newBreakdown ?? blankBreakdown(model),
        // A risk can hang off a threat as well as a scenario; the API copies the parent threat
        // when only a scenario is named, so an explicit threat here is the "no scenario" case.
        threat_id: newScenario ? undefined : newThreat || undefined,
        scenario_id: newScenario || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setNewTitle("");
      setNewScenario("");
      setNewThreat("");
      setSelectedId(String(row.id));
      toast("Risk recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const override = useMutation({
    mutationFn: (id: string) =>
      client.overrideRisk(id, {
        breakdown: overrideBreakdown ?? blankBreakdown(model),
        reason: overrideReason.trim(),
      }),    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setOverrideReason("");
      toast("Risk override saved; original score kept");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  return (
    <div className="workspace-body">
      <div className="page">
        <ScoringForm
          shape={model}
          value={newBreakdown ?? blankBreakdown(model)}
          label={`New risk scored with ${model.label}`}
          onChange={setNewBreakdown}
        />
        <form
          className="row toolbar toolbar-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (!newTitle.trim()) {
              toast("Risk title is required");
              return;
            }
            if (!newBreakdown || !riskBreakdownValid(newBreakdown)) {
              toast(`A complete ${model.method} breakdown is required`);
              return;
            }
            create.mutate();
          }}
        >
          <label className="field-tight field-uniform" data-width="lg">
            <span className="kicker">Title</span>
            <input
              aria-label="Risk title"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Residual risk"
            />
          </label>
          <label className="field-tight field-uniform" data-width="lg">
            <span className="kicker">Threat</span>
            <select
              aria-label="Risk threat"
              value={newThreat}
              disabled={Boolean(newScenario)}
              title={
                newScenario
                  ? "A scenario already names its threat; the risk is attached to that one"
                  : undefined
              }
              onChange={(e) => setNewThreat(e.target.value)}
            >
              <option value="">None</option>
              {catalog.threats.map((row) => (
                <option key={String(row.id)} value={String(row.id)}>
                  {String(row.title)}
                </option>
              ))}
            </select>
          </label>
          <label className="field-tight field-uniform" data-width="lg">
            <span className="kicker">Scenario</span>
            <select
              aria-label="Risk scenario"
              value={newScenario}
              onChange={(e) => {
                const next = e.target.value;
                setNewScenario(next);
                // A scenario belongs to one threat, so choosing it settles the threat too.
                const parent = catalog.scenarios.find((row) => String(row.id) === next);
                if (parent) setNewThreat(String(parent.threat_id ?? ""));
              }}
            >
              <option value="">None</option>
              {catalog.scenarios.map((row) => (
                <option key={String(row.id)} value={String(row.id)}>
                  {String(row.title)}
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn"
            type="submit"
            disabled={create.isPending || !newBreakdown || !riskBreakdownValid(newBreakdown)}
          >
            Record risk
          </button>
        </form>
        <div className="row row-wrap toolbar toolbar-end">
          <label className="check">
            <input
              type="checkbox"
              aria-label="Filter risks to the ones blocking the release"
              checked={blockingOnly}
              onChange={(e) => setBlockingOnly(e.target.checked)}
            />
            Only the {blockingCount} blocking the release
          </label>
          <label className="field-tight">
            <span className="kicker">Scored with</span>
            <select
              aria-label="Filter risks by scoring method"
              value={methodFilter}
              onChange={(e) => setMethodFilter(e.target.value)}
            >
              <option value="all">Every method</option>
              {methodsPresent.map((method) => (
                <option key={method} value={method}>
                  {methodLabel(method)}
                </option>
              ))}
            </select>
          </label>
          <label className="field-tight">
            <span className="kicker">Order by</span>
            <select
              aria-label="Order risks by"
              value={sortKey}
              onChange={(e) => chooseSortKey(e.target.value as RiskSortKey)}
            >
              {RISK_SORT_KEYS.map((key) => (
                <option key={key} value={key}>
                  {RISK_SORT_LABELS[key]}
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn"
            type="button"
            aria-label="Reverse the risk order"
            onClick={() => setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"))}
          >
            {sortDirection === "desc" ? "Worst first" : "Best first"}
          </button>
          <span className="kicker" role="status">
            {rows.length === allRows.length
              ? `${allRows.length} risk${allRows.length === 1 ? "" : "s"}`
              : `${rows.length} of ${allRows.length} risks`}
          </span>
          {rows.length !== allRows.length ? (
            <button
              className="btn"
              type="button"
              onClick={() => {
                setBlockingOnly(false);
                setMethodFilter("all");
              }}
            >
              Clear filters
            </button>
          ) : null}
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">{sortHeader("title", "Risk")}</th>
                <th scope="col">Scenario</th>
                <th scope="col">Breakdown</th>
                <th scope="col">{sortHeader("score", "Calculated")}</th>
                <th scope="col">{sortHeader("level", "Final")}</th>
                <th scope="col">{sortHeader("status", "Status")}</th>
                <th scope="col">Controls</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={7} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading risks…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && allRows.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty-row">No risks yet. Accept a candidate or record a scored risk.</td>
                </tr>
              )}
              {!q.isLoading && allRows.length > 0 && rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty-row">
                    No risk matches this filter. Clear it to see all {allRows.length}.
                  </td>
                </tr>
              )}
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
                      // A risk's scenario is a record of its own, so the table opens it rather than
                      // only naming it, with the scenario selected before the tab switches.
                      return (
                        <button
                          className="model-name-link"
                          type="button"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelectedId(String(r.scenario_id));
                            setTab("scenarios");
                          }}
                        >
                          {label}
                        </button>
                      );
                    })()}
                  </td>
                  <td className="kicker">
                    {breakdownSummary(r.breakdown)}
                    {r.override_score != null ? " (override)" : ""}
                  </td>
                  <td>{riskScoreText(String(r.scoring_method), Number(r.calculated_score))}</td>
                  <td>
                    {`${riskScoreText(String(r.scoring_method), Number(r.final_score))}${
                      r.level ? ` (${String(r.level)})` : ""
                    }`}
                  </td>
                  <td>
                    {(() => {
                      const expiredOn = expiredAcceptanceDate(r.status, r.accept_expires_at);
                      return expiredOn
                        ? `accepted (expired ${expiredOn})`
                        : prettyStatus(String(r.status));
                    })()}
                  </td>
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
            <div className="stack-md">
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
              <label className="field-tight">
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
              <label className="field-tight">
                <span className="kicker">Treatment notes</span>
                <textarea
                  aria-label="Treatment notes"
                  rows={2}
                  value={treatNotes}
                  onChange={(e) => setTreatNotes(e.target.value)}
                  placeholder={
                    strategy === "accept"
                      ? "Required — why this risk is accepted"
                      : "What compensating control or decision applies"
                  }
                />
              </label>
              {strategy === "accept" ? (
                <label className="field-tight">
                  <span className="kicker">Acceptance expires</span>
                  <input
                    aria-label="Acceptance expires"
                    value={acceptExpiresAt}
                    onChange={(e) => setAcceptExpiresAt(e.target.value)}
                    placeholder="YYYY-MM-DD or blank (never expires)"
                  />
                </label>
              ) : null}
              <button
                className="btn btn-primary"
                type="button"
                disabled={treat.isPending}
                onClick={() => {
                  if (!riskAcceptReasonValid(strategy, treatNotes)) {
                    toast("Accepting a risk requires a reason", "error");
                    return;
                  }
                  treat.mutate({
                    id: String(selected.id),
                    strategy,
                    notes: treatNotes.trim() || undefined,
                    accept_expires_at:
                      strategy === "accept" ? acceptExpiresAt.trim() || undefined : undefined,
                  });
                }}
              >
                Record treatment
              </button>
              {(() => {
                // A risk scored on a scenario may only reach its threat through that scenario.
                const linkedThreatId =
                  threatIdOf("risk", selected, catalog).trim() || threatIdForRisk(selected, catalog.scenarios);
                if (!linkedThreatId) return null;
                return (
                  <button
                    className="btn"
                    type="button"
                    onClick={() => {
                      setControlHandoff({ threatId: linkedThreatId });
                      setSelectedId(null);
                      setTab("controls");
                    }}
                  >
                    Add control for this threat
                  </button>
                );
              })()}
              <label className="field-tight">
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
              <label className="field-tight">
                <span className="kicker">Status notes</span>
                <textarea
                  aria-label="Risk status notes"
                  rows={2}
                  value={statusNotes}
                  onChange={(e) => setStatusNotes(e.target.value)}
                  placeholder={
                    status === "accepted"
                      ? "Required — why this risk is accepted"
                      : "Why this status now"
                  }
                />
              </label>
              {status === "accepted" ? (
                <label className="field-tight">
                  <span className="kicker">Acceptance expires</span>
                  <input
                    aria-label="Status acceptance expires"
                    value={statusAcceptExpiresAt}
                    onChange={(e) => setStatusAcceptExpiresAt(e.target.value)}
                    placeholder="YYYY-MM-DD or blank (never expires)"
                  />
                </label>
              ) : null}
              <button
                className="btn"
                type="button"
                disabled={patchStatus.isPending}
                onClick={() => {
                  if (!riskAcceptReasonValid(status, statusNotes)) {
                    toast("Accepting a risk requires a reason", "error");
                    return;
                  }
                  patchStatus.mutate(String(selected.id));
                }}
              >
                Save risk status
              </button>
              {treatments.data && treatments.data.length > 0 ? (
                <ol className="kicker numbered-list">
                  {treatments.data.map((row) => (
                    <li key={String(row.id)}>
                      {prettyStatus(String(row.status))}
                      {row.strategy ? ` · ${String(row.strategy)}` : ""}
                      {treatmentReviewDateSuffix(
                        row.accept_expires_at,
                        String(row.id) === latestTreatmentId(treatments.data ?? []),
                        selected.status,
                      )}
                      {row.notes ? ` — ${String(row.notes)}` : ""}
                    </li>
                  ))}
                </ol>
              ) : null}
          <label className="field-tight">
            <span className="kicker">Score again with</span>
            <select
              aria-label="Model to score this risk again with"
              value={rescoreModelId}
              onChange={(e) => {
                setRescoreModelId(e.target.value);
                setRescoreBreakdown(null);
              }}
            >
              {modelChoices.map((choice) => (
                <option key={choice.id} value={choice.id}>
                  {choice.shape.label} ({methodLabel(choice.shape.method)})
                </option>
              ))}
            </select>
          </label>
          {rescoreShape ? (
            <ScoringForm
              shape={rescoreShape}
              value={rescoreBreakdown ?? blankBreakdown(rescoreShape)}
              label={`Re-score with ${rescoreShape.label}`}
              onChange={setRescoreBreakdown}
            />
          ) : null}
          {selected.original_score !== null && selected.original_score !== undefined ? (
            <p className="kicker">
              First scored with {String(selected.original_scoring_method)} at{" "}
              {riskScoreText(String(selected.original_scoring_method), Number(selected.original_score))}
              {selected.rescored_at ? `; re-scored ${formatDateTime(String(selected.rescored_at))}` : ""}
            </p>
          ) : null}
          <button
            className="btn"
            type="button"
            disabled={rescore.isPending || !rescoreBreakdown}
            onClick={() => {
              if (!rescoreBreakdown) {
                toast("Pick a breakdown to score with");
                return;
              }
              rescore.mutate(String(selected.id));
            }}
          >
            Score again
          </button>
          {selected.breakdown?.method !== model.method ? (
            <p className="kicker">
              This risk was scored with {String(selected.scoring_method)} while the active model
              scores with {model.method}, so it cannot be overridden until it is scored again.
            </p>
          ) : null}
          <hr className="rule" />
          <p className="kicker">
            Override uses {model.label}
            {selected.breakdown?.method !== model.method
              ? ` — this risk was scored with ${String(selected.scoring_method)}, so it is overridden with that method`
              : ""}
          </p>
              <ScoringForm
                shape={
                  selected.breakdown?.method === model.method
                    ? model
                    : { ...model, method: selected.breakdown?.method ?? model.method }
                }
                value={overrideBreakdown ?? selected.breakdown ?? blankBreakdown(model)}
                label="Override breakdown"
                onChange={setOverrideBreakdown}
              />
              <label className="field-tight">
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
                disabled={
                  override.isPending ||
                  !overrideBreakdown ||
                  !riskOverrideValid(overrideBreakdown, overrideReason) ||
                  selected.breakdown?.method !== model.method
                }
                onClick={() => {
                  if (selected.breakdown?.method !== model.method) {
                    toast(
                      `This risk was scored with ${String(selected.scoring_method)}; the active model scores with ${model.method}`,
                    );
                    return;
                  }
                  if (!overrideBreakdown || !riskOverrideValid(overrideBreakdown, overrideReason)) {
                    toast("Override needs a complete breakdown and a reason");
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
  const setTab = useUi((s) => s.setTab);
  const setEvidenceRelate = useUi((s) => s.setEvidenceRelate);
  const controlHandoff = useUi((s) => s.controlHandoff);
  const setControlHandoff = useUi((s) => s.setControlHandoff);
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
  // "Add control for this threat" on a risk opens this toolbar with that threat already linked.
  useEffect(() => {
    if (!controlHandoff) return;
    setLinkThreatId(controlHandoff.threatId);
    setControlHandoff(null);
  }, [controlHandoff, setControlHandoff]);
  const attachEvidence = (controlId: string) => {
    setEvidenceRelate({ type: "control", id: controlId });
    setTab("evidence");
  };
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      // Verifying can close or reopen linked mitigate risks and change requirement coverage.
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["security-requirements", modelId] });
      void qc.invalidateQueries({ queryKey: ["requirements-coverage", modelId] });
      setNotes("");
      toast(result === "pass" ? "Control verified; linked mitigate risks close when every control is verified" : `Control marked ${result}`);
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Control implementation updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const linkThreat = useMutation({
    mutationFn: (id: string) => client.linkControlThreat(id, extraThreatId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["control-threats", selected?.id] });
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setExtraThreatId("");
      toast("Threat linked to control");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setSelectedId(String(row.id));
      setCreateNotes("");
      toast("Control implementation added");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      <div className="page">
        <div className="row toolbar toolbar-end">
          <label className="field-tight field-uniform" data-width="lg">
            <span className="kicker">Catalog control</span>
            <select
              aria-label="Catalog control"
              value={newControlId}
              onChange={(e) => setNewControlId(e.target.value)}
            >
              {(catalogList.data ?? []).map((c) => (
                <option key={String(c.control_id)} value={String(c.control_id)}>
                  {String(c.name ?? c.control_id)}
                </option>
              ))}
            </select>
          </label>
          <label className="field-tight field-uniform" data-width="lg">
            <span className="kicker">Link threat (optional)</span>
            <select
              aria-label="Link threat"
              value={linkThreatId}
              onChange={(e) => setLinkThreatId(e.target.value)}
            >
              <option value="">None</option>
              {(threats.data ?? []).map((t) => (
                <option key={String(t.id)} value={String(t.id)}>
                  {String(t.title)}
                </option>
              ))}
            </select>
          </label>
          <input className="search filter-input control-notes"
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
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Control</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={2} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading controls…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && (rows.length === 0 || (q.data ?? []).length === 0) && (
                <tr>
                  <td colSpan={2} className="empty-row">No control implementations yet. Add one from the catalog, or accept a candidate that recommends controls.</td>
                </tr>
              )}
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
            <div className="stack-md">
              <label className="field-tight">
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
              <label className="field-tight">
                <span className="kicker">Owner</span>
                <input
                  aria-label="Control owner"
                  value={owner}
                  onChange={(e) => setOwner(e.target.value)}
                  placeholder="Team or person"
                />
              </label>
              {selectedCatalog ? (
                <div className="stack">
                  {String(selectedCatalog.objective ?? "").trim() ? (
                    <div className="stack-sm">
                      <span className="kicker">Objective</span>
                      <p className="kicker">
                        {String(selectedCatalog.objective)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.implementation_guidance ?? "").trim() ? (
                    <div className="stack-sm">
                      <span className="kicker">Implementation guidance</span>
                      <p className="kicker">
                        {String(selectedCatalog.implementation_guidance)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.verification_procedure ?? "").trim() ? (
                    <div className="stack-sm">
                      <span className="kicker">Verification procedure</span>
                      <p className="kicker">
                        {String(selectedCatalog.verification_procedure)}
                      </p>
                    </div>
                  ) : null}
                  {String(selectedCatalog.evidence_requirements ?? "").trim() ? (
                    <div className="stack-sm">
                      <span className="kicker">Evidence required</span>
                      <p className="kicker">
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
              <label className="field-tight">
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
              <label className="field-tight">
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
              <label className="field-tight">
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
                <div className="row-sm">
                  <p className="kicker">Pass requires evidence linked to this control.</p>
                  <button
                    className="btn btn-primary"
                    type="button"
                    onClick={() => attachEvidence(String(selected.id))}
                  >
                    Attach evidence
                  </button>
                </div>
              ) : (
                <button
                  className="btn"
                  type="button"
                  onClick={() => attachEvidence(String(selected.id))}
                >
                  Attach evidence
                </button>
              )}
              <button
                className="btn btn-primary"
                type="button"
                disabled={verify.isPending || passBlocked}
                onClick={() => verify.mutate(String(selected.id))}
              >
                Record verification
              </button>
              {verifications.data && verifications.data.length > 0 ? (
                <div className="stack-sm">
                  <span className="kicker">Verification history</span>
                  <ol className="kicker numbered-list">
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const reopen = useMutation({
    mutationFn: (id: string) => client.storedReport(id),
    onSuccess: (data) => setOpened(data),
    onError: (err: Error) => toast(err.message, "error"),
  });
  const downloadPdf = useMutation({
    mutationFn: (id: string) => client.reportPdf(id),
    onSuccess: ({ blob, filename }) => {
      downloadBlob(filename, blob);
      toast(`Downloaded ${filename}`);
    },
    onError: (err: Error) => toast(err.message, "error"),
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
        <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Report kind" className="field-lg">
          <option value="technical">Technical report</option>
          <option value="executive">Executive report</option>
        </select>
        <select
          value={format}
          onChange={(e) => setFormat(e.target.value as "markdown" | "html")}
          aria-label="Report format"
          className="field-sm"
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
      {listed.isError && (
        <QueryError message={(listed.error as Error).message} onRetry={() => void listed.refetch()} />
      )}
      {previewBody && previewFormat !== "html" ? <div className="pre">{previewBody}</div> : null}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Kind</th>
            <th scope="col">Format</th>
            <th scope="col">Created</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {listed.isLoading && (
            <tr>
              <td colSpan={4} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading reports…</span>
              </td>
            </tr>
          )}
          {!listed.isLoading && !listed.isError && (listed.data ?? []).length === 0 && (
            <tr>
              <td colSpan={4} className="empty-row">
                Reports bind to the current model revision and latest analysis run. Render one above.
              </td>
            </tr>
          )}
          {(listed.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td>{String(r.kind ?? r.id)}</td>
              <td>{String(r.format ?? "markdown")}</td>
              <td className="mono">{formatDate(r.created_at)}</td>
              <td className="table-actions">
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
      </div>
    </div>
  );
}

function Activity({
  modelId,
  user,
  roster,
}: {
  modelId: string;
  user: AuthUser;
  roster: PresenceEvent[];
}) {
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
  const requirements = useQuery({
    queryKey: ["security-requirements", modelId],
    queryFn: () => client.securityRequirements(modelId),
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
    if (relatedType === "requirement") {
      return (requirements.data ?? []).map((row) => ({
        id: String(row.id),
        label: String((row.code ? row.code + " " : "") + (row.title ?? row.id)),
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
    requirements.data,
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteComment(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["activity", modelId] });
      toast("Comment deleted");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  return (
    <div className="page">
      <h2 className="display panel-title">
        Activity
      </h2>
      <CollaboratorsStrip roster={roster} selfId={user.id} />
      <p className="kicker">
        Async comments and model-scoped audit events, plus live collaboration presence above.
        Presence is not CRDT co-editing — the architecture lock remains the write gate. A comment
        may point at a threat, scenario, risk, control, finding, candidate, or remediation that
        already exists on the model.
      </p>
      <form
        className="stack form-narrow"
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
        <div className="row toolbar-end">
          <label className="field field-sm">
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
            <option value="requirement">Requirement</option>
            </select>
          </label>
          {relatedType ? (
            <label className="field field-md">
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
          {post.isPending ? "Posting…" : "Post comment"}
        </button>
      </form>
      {activity.isError && (
        <QueryError
          message={(activity.error as Error).message}
          onRetry={() => void activity.refetch()}
        />
      )}
      {activity.isLoading && (
        <div className="busy" role="status" aria-busy="true">Loading activity…</div>
      )}
      {!activity.isLoading && !activity.isError && (activity.data ?? []).length === 0 && (
        <div className="empty">No comments or model activity yet.</div>
      )}
      <div className="stack-md section-block">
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
              className="admin-block note"
              data-selected={selectedId === id ? "true" : undefined}
            >
              <div className="row row-between">
                <div>
                  <span className={statusChipClass(kind)}>{kind}</span>{" "}
                  <strong>{String(item.summary)}</strong>
                  <div className="kicker">
                    {formatDateTime(item.at)}
                    {item.actor ? ` · ${String(item.actor)}` : ""}
                    {kind === "comment" && item.resource_type
                      ? ` · ${String(item.resource_type)} ${String(item.resource_id ?? "")}`
                      : ""}
                  </div>
                </div>
                {canDelete && (
                  <button
                    className="btn btn-danger"
                    type="button"
                    disabled={remove.isPending}
                    onClick={() => remove.mutate(id)}
                  >
                    {remove.isPending ? "Deleting…" : "Delete"}
                  </button>
                )}
              </div>
              {item.body ? <p className="wrap-anywhere note-body">{String(item.body)}</p> : null}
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
      <div className="row toolbar">
        <input className="search filter-input"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="Action"
          aria-label="Audit action filter"
        />
        <input className="search filter-input"
          value={resourceType}
          onChange={(e) => setResourceType(e.target.value)}
          placeholder="Resource type"
          aria-label="Audit resource type filter"
        />
      </div>
      {q.isError && (
        <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />
      )}
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Action</th>
            <th scope="col">Resource</th>
          </tr>
        </thead>
        <tbody>
          {q.isLoading && (
            <tr>
              <td colSpan={3} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading audit events…</span>
              </td>
            </tr>
          )}
          {!q.isLoading && !q.isError && (q.data ?? []).length === 0 && (
            <tr>
              <td colSpan={3} className="empty-row">No audit events for this threat model yet.</td>
            </tr>
          )}
          {(q.data ?? []).map((e) => (
            <tr key={String(e.id)}>
              <td className="mono">{formatDateTime(e.created_at)}</td>
              <td>{String(e.action)}</td>
              <td>
                <span className="mono">{String(e.resource_type)}</span>{" "}
                {String(e.resource_id ?? "")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </div>
  );
}

// The active risk model's method, factor set, axes, and ladder. A stored definition that cannot
// score with its own method falls back to the platform defaults, matching what the server does
// when it normalizes a definition.
function parseRiskModel(models: Array<Record<string, unknown>> | undefined): RiskModelShape {
  const fallback: RiskModelShape = {
    method: "dread",
    factors: [...DREAD_FACTORS],
    likelihood: [1, 2, 3, 4, 5],
    impact: [1, 2, 3, 4, 5],
    bands: DREAD_BANDS,
    label: "Default DREAD@1.0.0",
  };
  if (!models?.length) return fallback;
  const orgDefault = models.find((m) => m.is_default && m.organization_id);
  const anyDefault = models.find((m) => m.is_default);
  const chosen = orgDefault ?? anyDefault ?? models[0];
  if (!chosen) return fallback;
  let def: Record<string, unknown> = {};
  const raw = chosen.definition_json ?? chosen.definition;
  if (typeof raw === "string") {
    try {
      def = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return fallback;
    }
  } else if (raw && typeof raw === "object") {
    def = raw as Record<string, unknown>;
  }
  const method: RiskMethod =
    def.method === "cvss_31" || def.method === "matrix" || def.method === "dread"
      ? def.method
      : "dread";
  const factors = Array.isArray(def.factors)
    ? def.factors.filter((factor): factor is string => typeof factor === "string")
    : fallback.factors;
  const axis = (value: unknown, fallbackAxis: number[]): number[] => {
    const parsed = Array.isArray(value)
      ? value.map(Number).filter((n) => Number.isFinite(n))
      : [];
    return parsed.length ? parsed : fallbackAxis;
  };
  const bands = Array.isArray(def.bands)
    ? def.bands
        .map((band) => band as { max?: unknown; level?: unknown })
        .filter((band) => Number.isFinite(Number(band.max)) && typeof band.level === "string")
        .map((band) => ({ max: Number(band.max), level: String(band.level) }))
    : [];
  return {
    method,
    factors: factors.length ? factors : fallback.factors,
    likelihood: axis(def.likelihood, fallback.likelihood),
    impact: axis(def.impact, fallback.impact),
    bands: bands.length ? bands : defaultBands(method),
    label: `${String(chosen.name)}@${String(chosen.version)}`,
  };
}

/// The shape of every risk model the organization can see, keyed by id, so an interface can offer
/// to score with one and render that model's own form.
function riskModelsById(
  models: Array<Record<string, unknown>> | undefined,
): Array<{ id: string; shape: RiskModelShape }> {
  if (!models?.length) return [];
  return models
    .map((row) => ({
      id: String(row.id ?? ""),
      shape: parseRiskModel([row]),
    }))
    .filter((row) => row.id.length > 0);
}

/// The factor keys as a human reads them: `affected_users` is "Affected users".
function factorLabel(factor: string): string {
  const words = factor.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/// A metric key as a human reads it: `attack_vector` is "Attack vector".
function metricLabel(key: string): string {
  return factorLabel(key);
}

const DREAD_FACTOR_RANGE = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

/// How each ordering reads in the risk table's control.
const RISK_SORT_LABELS: Record<RiskSortKey, string> = {
  score: "Score",
  level: "Band",
  title: "Title",
  updated: "Recently updated",
  status: "Status",
};

/// How a scoring method reads to a person, for a table cell or a filter option.
function methodLabel(method: unknown): string {
  switch (method) {
    case "dread":
      return "DREAD";
    case "cvss_31":
      return "CVSS v3.1";
    case "matrix":
      return "Likelihood × Impact";
    default:
      return String(method ?? "unknown");
  }
}

/// The platform's own ladders, used when the API has not answered yet or a model carries none.
/// The server always normalizes a stored definition, so these are a preview fallback only.
const DREAD_BANDS = [
  { max: 14, level: "low" },
  { max: 24, level: "medium" },
  { max: 30, level: "high" },
  { max: Number.MAX_SAFE_INTEGER, level: "critical" },
];
const MATRIX_BANDS = [
  { max: 5, level: "low" },
  { max: 10, level: "medium" },
  { max: 15, level: "high" },
  { max: Number.MAX_SAFE_INTEGER, level: "critical" },
];
const CVSS_BANDS = [
  { max: 39, level: "low" },
  { max: 69, level: "medium" },
  { max: 89, level: "high" },
  { max: Number.MAX_SAFE_INTEGER, level: "critical" },
];

/// The ladder a method falls back to, mirroring the engine's own defaults.
function defaultBands(method: RiskMethod): Array<{ max: number; level: string }> {
  switch (method) {
    case "matrix":
      return MATRIX_BANDS;
    case "cvss_31":
      return CVSS_BANDS;
    case "dread":
      return DREAD_BANDS;
  }
}

/// A blank breakdown for a method, seeded with the middle of each range so the form opens on a
/// scorable value rather than an invalid one.
function blankBreakdown(shape: RiskModelShape): RiskBreakdown {
  switch (shape.method) {
    case "dread":
      return {
        method: "dread",
        factors: shape.factors.map((factor) => ({ factor, value: 5 })),
      };
    case "matrix":
      return {
        method: "matrix",
        likelihood: shape.likelihood[Math.floor(shape.likelihood.length / 2)] ?? 1,
        impact: shape.impact[Math.floor(shape.impact.length / 2)] ?? 1,
      };
    case "cvss_31":
      return {
        method: "cvss_31",
        attack_vector: "network",
        attack_complexity: "low",
        privileges_required: "none",
        user_interaction: "none",
        scope: "unchanged",
        confidentiality: "high",
        integrity: "high",
        availability: "high",
      };
  }
}

/// The band a preview reads as for a method whose score is not the DREAD total. A CVSS base score
/// is tenths, which is what the ladder counts; a matrix total is the product of the axes.
function breakdownTotal(breakdown: RiskBreakdown): number {
  switch (breakdown.method) {
    case "matrix":
      return breakdown.likelihood * breakdown.impact;
    case "cvss_31":
      return 0;
    case "dread":
      return riskBreakdownTotal(breakdown);
  }
}

/// The current selections of a form, whatever method they belong to: keyed by factor name for
/// DREAD, `likelihood`/`impact` for the matrix, and metric key for CVSS.
function breakdownValues(value: RiskBreakdown): Record<string, string> {
  switch (value.method) {
    case "dread":
      return Object.fromEntries(value.factors.map((row) => [row.factor, String(row.value)]));
    case "matrix":
      return { likelihood: String(value.likelihood), impact: String(value.impact) };
    case "cvss_31":
      return Object.fromEntries(
        CVSS31_METRICS.map(([key]) => [key, String(value[key] ?? "")]),
      );
  }
}

/// Turns the form's selections back into the breakdown its method submits.
function valuesToBreakdown(
  method: RiskMethod,
  shape: RiskModelShape,
  values: Record<string, string>,
): RiskBreakdown {
  switch (method) {
    case "dread":
      return {
        method: "dread",
        factors: shape.factors.map((factor) => ({
          factor,
          value: Number(values[factor] ?? 5),
        })),
      };
    case "matrix":
      return {
        method: "matrix",
        likelihood: Number(values.likelihood ?? shape.likelihood[0] ?? 1),
        impact: Number(values.impact ?? shape.impact[0] ?? 1),
      };
    case "cvss_31":
      return {
        method: "cvss_31",
        ...Object.fromEntries(CVSS31_METRICS.map(([key]) => [key, values[key] ?? ""])),
      };
  }
}

/// The controls for one method's scores, driven by the model's own factor set or axes so the form
/// always matches what the server will accept.
function scoringControls(
  method: RiskMethod,
  shape: RiskModelShape,
  values: Record<string, string>,
  setValue: (key: string, value: string) => void,
  setAll: (value: string) => void,
): ReactNode {
  switch (method) {
    case "dread":
      return (
        <div className="row row-wrap">
          {shape.factors.map((factor) => (
            <label className="field-tight" key={factor}>
              <span className="kicker">{factorLabel(factor)}</span>
              <select
                aria-label={`Risk ${factor}`}
                value={values[factor] ?? "5"}
                onChange={(e) => setValue(factor, e.target.value)}
              >
                {DREAD_FACTOR_RANGE.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <label className="field-tight">
            <span className="kicker">Set all</span>
            <select
              aria-label="Set every risk factor"
              value={values[shape.factors[0]] ?? "5"}
              onChange={(e) => setAll(e.target.value)}
            >
              {DREAD_FACTOR_RANGE.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        </div>
      );
    case "matrix":
      return (
        <div className="row">
          <label className="field-tight">
            <span className="kicker">Likelihood</span>
            <select
              aria-label="Risk likelihood"
              value={values.likelihood ?? String(shape.likelihood[0] ?? 1)}
              onChange={(e) => setValue("likelihood", e.target.value)}
            >
              {shape.likelihood.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <label className="field-tight">
            <span className="kicker">Impact</span>
            <select
              aria-label="Risk impact"
              value={values.impact ?? String(shape.impact[0] ?? 1)}
              onChange={(e) => setValue("impact", e.target.value)}
            >
              {shape.impact.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        </div>
      );
    case "cvss_31":
      return (
        <div className="row row-wrap">
          {CVSS31_METRICS.map(([key, abbreviation, metricValues]) => (
            <label className="field-tight" key={key}>
              <span className="kicker">
                {abbreviation} · {metricLabel(key)}
              </span>
              <select
                aria-label={`CVSS ${key}`}
                value={values[key] ?? metricValues[0]}
                onChange={(e) => setValue(key, e.target.value)}
              >
                {metricValues.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
          ))}
        </div>
      );
  }
}

/// The CVSS controls, with a paste field above them: typing eight metrics is slow, and a vector is
/// what a scanner or a colleague hands over.
function cvssControls(
  values: Record<string, string>,
  setValue: (key: string, value: string) => void,
  applyVector: (values: Record<string, string>) => void,
  vectorError: string | null,
  setVectorError: (error: string | null) => void,
): ReactNode {
  return (
    <div className="stack-sm">
      <label className="field-tight">
        <span className="kicker">Paste a vector</span>
        <input
          className="search filter-input"
          aria-label="Paste a CVSS vector"
          placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
          onChange={(e) => {
            const text = e.target.value;
            if (!text.trim()) {
              setVectorError(null);
              applyVector({});
              return;
            }
            const parsed = parseCvssVector(text);
            if (parsed.ok) {
              setVectorError(null);
              applyVector(parsed.values);
            } else {
              setVectorError(parsed.error);
            }
          }}
        />
      </label>
      {vectorError ? (
        <p className="kicker" role="alert">
          {vectorError}
        </p>
      ) : null}
      <div className="row row-wrap">
        {CVSS31_METRICS.map(([key, abbreviation, metricValues]) => (
          <label className="field-tight" key={key}>
            <span className="kicker">
              {abbreviation} · {metricLabel(key)}
            </span>
            <select
              aria-label={`CVSS ${key}`}
              value={values[key] ?? metricValues[0]}
              onChange={(e) => setValue(key, e.target.value)}
            >
              {metricValues.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>
    </div>
  );
}

/// A scoring form for the active model's method. DREAD and the matrix show the total they will
/// store; CVSS shows the vector, because the base score is the engine's arithmetic to make.
///
/// The model's method drives the form. A value in another method is rendered as that method's blank
/// (through `blankBreakdown`), so no combination of model and stored risk can leave the form empty
/// with no way to submit.
function ScoringForm({
  shape,
  value,
  label,
  onChange,
}: {
  shape: RiskModelShape;
  value: RiskBreakdown;
  label: string;
  onChange: (next: RiskBreakdown) => void;
}) {
  const [vectorError, setVectorError] = useState<string | null>(null);
  const active = value.method === shape.method ? value : blankBreakdown(shape);
  const values = breakdownValues(active);
  const total = breakdownTotal(active);
  const preview =
    active.method === "cvss_31"
      ? breakdownSummary(active)
      : `score ${riskScoreText(active.method, total)} (${riskLevelFor(total, shape.bands)})`;
  const setValue = (key: string, next: string) =>
    onChange(valuesToBreakdown(shape.method, shape, { ...values, [key]: next }));
  const setAll = (next: string) =>
    onChange(
      valuesToBreakdown(
        shape.method,
        shape,
        Object.fromEntries(shape.factors.map((factor) => [factor, next])),
      ),
    );
  // A pasted vector fills the selects; an unreadable one is reported and leaves them alone, so a
  // half-typed vector never silently becomes a different one.
  const applyVector = (parsed: Record<string, string>) => {
    if (Object.keys(parsed).length === 0) return;
    onChange({ method: "cvss_31", ...parsed });
  };
  return (
    <div className="stack-sm">
      <p className="kicker">
        {label}: {describedMethod(shape.method)} — {preview}
      </p>
      {shape.method === "cvss_31"
        ? cvssControls(values, setValue, applyVector, vectorError, setVectorError)
        : scoringControls(shape.method, shape, values, setValue, setAll)}
    </div>
  );
}

/// How a method reads to a person, for the form's caption.
function describedMethod(method: RiskMethod): string {
  switch (method) {
    case "dread":
      return "five factors, each 1–10, summed";
    case "matrix":
      return "likelihood x impact";
    case "cvss_31":
      return "the eight CVSS v3.1 base metrics";
  }
}

function Remediation({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const remediationHandoff = useUi((s) => s.remediationHandoff);
  const setRemediationHandoff = useUi((s) => s.setRemediationHandoff);
  const q = useQuery({ queryKey: ["remediation", modelId], queryFn: () => client.remediation(modelId) });
  const findings = useQuery({ queryKey: ["findings", modelId], queryFn: () => client.findings(modelId) });
  const catalog = useWorkCatalog(modelId);
  const rows = q.data ?? [];
  const findingRows = useMemo(() => findings.data ?? [], [findings.data]);
  const [statusFilter, setStatusFilter] = useState<RemediationStatusFilter>("all");
  const visibleRows = filterRemediationByStatus(rows, statusFilter);
  const selected = visibleRows.find((row) => String(row.id) === selectedId) ?? visibleRows[0];
  const [newFindingId, setNewFindingId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newAssignee, setNewAssignee] = useState("");
  const [newDueAt, setNewDueAt] = useState("");
  // Finding carried over by "View in Remediation"; its existing task is selected once tasks load.
  const [handoffFindingId, setHandoffFindingId] = useState<string | null>(null);
  const findingTitle = (id: string) =>
    findingRows.find((row) => String(row.id) === id)?.title;
  const chooseFinding = (id: string) => {
    const previous = newFindingId ? defaultRemediationTitle(findingTitle(newFindingId)) : "";
    const next = id ? defaultRemediationTitle(findingTitle(id)) : "";
    setNewTitle((current) => nextRemediationTitle(current, previous, next));
    setNewFindingId(id);
  };
  // Once findings load, default to the first one unless a handoff chose it. Only once, so
  // clearing the selector or finishing a create does not pick a finding again.
  const [findingDefaulted, setFindingDefaulted] = useState(false);
  useEffect(() => {
    if (findingDefaulted || remediationHandoff || handoffFindingId || !findings.isSuccess) return;
    setFindingDefaulted(true);
    if (newFindingId || findingRows.length === 0) return;
    const first = findingRows[0];
    setNewFindingId(String(first.id));
    setNewTitle((current) => (current.trim() ? current : defaultRemediationTitle(first.title)));
  }, [findingDefaulted, remediationHandoff, handoffFindingId, findings.isSuccess, newFindingId, findingRows]);
  useEffect(() => {
    if (!remediationHandoff) return;
    setNewFindingId(remediationHandoff.findingId);
    setNewTitle((current) => (current.trim() ? current : remediationHandoff.title));
    setHandoffFindingId(remediationHandoff.findingId);
    setStatusFilter("all");
    setFindingDefaulted(true);
    setRemediationHandoff(null);
  }, [remediationHandoff, setRemediationHandoff]);
  useEffect(() => {
    if (handoffFindingId === null || !q.isSuccess) return;
    const existing = (q.data ?? []).find((row) => String(row.finding_id) === handoffFindingId);
    if (existing) setSelectedId(String(existing.id));
    setHandoffFindingId(null);
  }, [handoffFindingId, q.isSuccess, q.data, setSelectedId]);
  const create = useMutation({
    mutationFn: () =>
      client.createRemediation(modelId, {
        finding_id: newFindingId,
        title: newTitle.trim(),
        assignee: newAssignee.trim() || undefined,
        due_at: newDueAt.trim() || undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["dashboard"] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setStatusFilter("all");
      setSelectedId(String(row.id));
      setNewTitle("");
      setNewAssignee("");
      setNewDueAt("");
      toast("Remediation task added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Remediation updated");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  if (q.isError) {
    return <QueryError message={(q.error as Error).message} onRetry={() => void q.refetch()} />;
  }
  const noFindings = findings.isSuccess && findingRows.length === 0;
  const canCreate = Boolean(newFindingId) && Boolean(newTitle.trim()) && !create.isPending;
  return (
    <div className="workspace-body">
      <div className="page">
        <form
          className="row toolbar toolbar-end"
          aria-label="Add remediation task"
          onSubmit={(event) => {
            event.preventDefault();
            if (canCreate) create.mutate();
          }}
        >
          <label className="field-tight field-uniform" data-width="xl">
            <span className="kicker">Finding</span>
            <select
              aria-label="Remediation finding"
              value={newFindingId}
              disabled={findingRows.length === 0}
              onChange={(e) => chooseFinding(e.target.value)}
            >
              <option value="">Select a finding…</option>
              {findingRows.map((finding) => (
                <option key={String(finding.id)} value={String(finding.id)}>
                  {String(finding.title)}
                  {finding.severity ? " (" + String(finding.severity) + ")" : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="field-tight field-uniform" data-width="xl">
            <span className="kicker">Title</span>
            <input
              aria-label="New remediation title"
              value={newTitle}
              disabled={noFindings}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Task title"
            />
          </label>
          <label className="field-tight field-uniform" data-width="md">
            <span className="kicker">Assignee</span>
            <input
              aria-label="New remediation assignee"
              value={newAssignee}
              disabled={noFindings}
              onChange={(e) => setNewAssignee(e.target.value)}
              placeholder="Optional owner or team"
            />
          </label>
          <label className="field-tight field-uniform" data-width="md">
            <span className="kicker">Due date</span>
            <input
              type="date"
              aria-label="New remediation due date"
              value={newDueAt}
              disabled={noFindings}
              onChange={(e) => setNewDueAt(e.target.value)}
            />
          </label>
          <button className="btn btn-primary" type="submit" disabled={!canCreate || noFindings}>
            {create.isPending ? "Adding…" : "Add task"}
          </button>
          {noFindings && (
            <p className="kicker" role="status">
              No findings yet. Accept a threat or import SARIF on the Findings tab before adding a remediation task.
            </p>
          )}
        </form>
        <div className="row toolbar">
          <label className="field-tight">
            <span className="kicker">Status</span>
            <select
              aria-label="Filter remediation by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as RemediationStatusFilter)}
            >
              {REMEDIATION_STATUS_FILTERS.map((item) => (
                <option key={item} value={item}>
                  {item === "all" ? "All statuses" : prettyStatus(item)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Task</th>
                <th scope="col">Assignee</th>
                <th scope="col">Due</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading && (
                <tr>
                  <td colSpan={4} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading remediation…</span>
                  </td>
                </tr>
              )}
              {!q.isLoading && rows.length === 0 && (
                <tr>
                  <td colSpan={4} className="empty-row">No remediation tasks yet. Add a task above, accept a finding-backed threat, or open a task from Findings.</td>
                </tr>
              )}
              {!q.isLoading && rows.length > 0 && visibleRows.length === 0 && (
                <tr>
                  <td colSpan={4} className="empty-row">No {prettyStatus(statusFilter)} remediation tasks.</td>
                </tr>
              )}
              {visibleRows.map((t) => (
                <tr
                  key={String(t.id)}
                  data-clickable="true"
                  data-selected={String(t.id) === String(selected?.id)}
                  onClick={() => setSelectedId(String(t.id))}
                >
                  <td>{String(t.title)}</td>
                  <td>{String(t.assignee ?? "—")}</td>
                  <td className="mono">
                    {String(t.due_at ?? "—").slice(0, 10)}
                    {remediationOverdue(t.status, t.due_at) ? (
                      <>
                        {" "}
                        <span className="chip chip-danger">Overdue</span>
                      </>
                    ) : null}
                  </td>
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
            <div className="stack-md">
              <label className="field-tight">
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
              <label className="field-tight">
                <span className="kicker">Assignee</span>
                <input
                  className="search"
                  aria-label="Remediation assignee"
                  value={assignee}
                  onChange={(e) => setAssignee(e.target.value)}
                  placeholder="Owner or team"
                />
              </label>
              <label className="field-tight">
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const restore = useMutation({
    mutationFn: (id: string) => client.restoreSnapshot(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["architecture", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Snapshot restored");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
      <div className="stack">
        <h3 className="section-title">{title}</h3>
        {empty ? (
          <p className="kicker">
            No changes
          </p>
        ) : (
          <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Change</th>
                <th scope="col">Item</th>
                <th scope="col">Detail</th>
                <th scope="col"></th>
              </tr>
            </thead>
            <tbody>
              {data.added.map((item) => (
                <tr key={`added-${item.id}`}>
                  <td>Added</td>
                  <td>{item.label}</td>
                  <td className="mono">{item.id}</td>
                  <td className="table-actions">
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
                  <td className="table-actions">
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
                  <td className="table-actions">
                    <button className="btn" type="button" onClick={() => open(targetOf(item))}>
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
      </div>
    );
  };
  const emptyDiff = { added: [], removed: [], changed: [] };
  return (
    <div className="page">
      <div className="row">
        <button className="btn btn-primary" onClick={() => snapshot.mutate()} disabled={snapshot.isPending}>
          {snapshot.isPending ? "Creating…" : "Create snapshot"}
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
      {revisions.isError && (
        <QueryError message={(revisions.error as Error).message} onRetry={() => void revisions.refetch()} />
      )}
      {snapshots.isError && (
        <QueryError message={(snapshots.error as Error).message} onRetry={() => void snapshots.refetch()} />
      )}
      {diff.isError && <QueryError message={(diff.error as Error).message} onRetry={() => void diff.refetch()} />}
      {diff.data && (
        <div className="stack-lg">
          <p className="kicker">
            {diff.data.scope} compare r{diff.data.from_revision} → r{diff.data.to_revision}
            {" · "}
            elements +{diff.data.elements.added.length}/−{diff.data.elements.removed.length}/~{diff.data.elements.changed.length}
            {", "}
            threats +{(diff.data.threats ?? emptyDiff).added.length}/−{(diff.data.threats ?? emptyDiff).removed.length}/~
            {(diff.data.threats ?? emptyDiff).changed.length}
          </p>
          <p className="kicker">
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
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Revision</th>
            <th scope="col">Summary</th>
            <th scope="col">Created</th>
          </tr>
        </thead>
        <tbody>
          {revisions.isLoading && (
            <tr>
              <td colSpan={3} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading revisions…</span>
              </td>
            </tr>
          )}
          {!revisions.isLoading && !revisions.isError && (revisions.data ?? []).length === 0 && (
            <tr>
              <td colSpan={3} className="empty-row">No revisions captured yet.</td>
            </tr>
          )}
          {(revisions.data ?? []).map((r) => (
            <tr key={String(r.id)}>
              <td className="mono">{String(r.revision_number)}</td>
              <td>{String(r.summary ?? "")}</td>
              <td className="mono">{formatDate(r.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Snapshot</th>
            <th scope="col"></th>
          </tr>
        </thead>
        <tbody>
          {snapshots.isLoading && (
            <tr>
              <td colSpan={2} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading snapshots…</span>
              </td>
            </tr>
          )}
          {!snapshots.isLoading && !snapshots.isError && (snapshots.data ?? []).length === 0 && (
            <tr>
              <td colSpan={2} className="empty-row">No snapshots yet. Create one to restore this state later.</td>
            </tr>
          )}
          {(snapshots.data ?? []).map((s) => (
            <tr key={String(s.id)}>
              <td>{String(s.name)}</td>
              <td className="table-actions">
                <button className="btn" onClick={() => restore.mutate(String(s.id))}>
                  {restore.isPending ? "Restoring…" : "Restore"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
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
  const requirements = useQuery({
    queryKey: ["security-requirements", modelId],
    queryFn: () => client.securityRequirements(modelId),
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
    if (relatedType === "requirement") {
      return (requirements.data ?? []).map((row) => ({
        id: String(row.id),
        label: String((row.code ? row.code + " " : "") + (row.title ?? row.id)),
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
    requirements.data,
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
    onError: (error: Error) => toast(error.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteReference(id),
    onSuccess: async () => {
      toast("Reference removed");
      await qc.invalidateQueries({ queryKey: ["references", modelId] });
    },
    onError: (error: Error) => toast(error.message, "error"),
  });
  const rows = references.data ?? [];
  return (
    <div className="page">
      <h2 className="display panel-title">
        References
      </h2>
      <p className="kicker">Link an external page to a record that already exists on this model.</p>
      <div className="row toolbar toolbar-end">
        <label className="field field-sm">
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
            <option value="requirement">Requirement</option>
          </select>
        </label>
        <label className="field field-md">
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
        <label className="field field-flex">
          <span>Title</span>
          <input
            className="search"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            aria-label="Reference title"
          />
        </label>
        <label className="field field-flex-2">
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
          className="btn btn-primary"
          type="button"
          disabled={create.isPending || !title.trim() || !url.trim() || !relatedId.trim()}
          onClick={() => create.mutate()}
        >
          {create.isPending ? "Recording…" : "Record reference"}
        </button>
      </div>
      {references.isError && (
        <QueryError message={(references.error as Error).message} onRetry={() => void references.refetch()} />
      )}
      {references.isLoading && (
        <div className="busy" role="status" aria-busy="true">Loading references…</div>
      )}
      {!references.isLoading && !references.isError && rows.length === 0 && (
        <div className="empty">No external references on this model yet.</div>
      )}
      <ul className="stack-sm">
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
            <button
              className="btn btn-danger"
              type="button"
              disabled={remove.isPending}
              onClick={() => remove.mutate(rowId)}
            >
              {remove.isPending ? "Removing…" : "Remove reference"}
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
  const evidenceRelate = useUi((s) => s.evidenceRelate);
  const setEvidenceRelate = useUi((s) => s.setEvidenceRelate);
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
    document.getElementById("evidence-" + selectedId)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, evidence.data]);
  useEffect(() => {
    if (!evidenceRelate) return;
    setRelatedType(evidenceRelate.type);
    setRelatedId(evidenceRelate.id);
    setEvidenceRelate(null);
  }, [evidenceRelate, setEvidenceRelate]);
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
  const requirements = useQuery({
    queryKey: ["security-requirements", modelId],
    queryFn: () => client.securityRequirements(modelId),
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
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      toast("Evidence recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const removeEvidence = useMutation({
    mutationFn: (id: string) => client.deleteEvidence(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setSelectedId("");
      toast("Evidence removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
    if (relatedType === "requirement") {
      return (requirements.data ?? []).map((row) => ({
        id: String(row.id),
        label: String((row.code ? row.code + " " : "") + (row.title ?? row.id)),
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
    requirements.data,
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
    <div className="page">
      <h2 className="display panel-title">
        Evidence
      </h2>
      <p className="kicker">
        Cite notes, URLs, or uploaded files against threats, scenarios, risks, controls, findings, candidates, remediation, or requirements. Do not invent evidence.
      </p>
      <div className="row toolbar toolbar-end">
        <label className="field field-sm">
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
        <label className="field field-flex">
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
          <label className="field field-flex-2">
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
          <label className="field field-flex-2">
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
          <label className="field field-flex-2">
            <span>File (max 2 MiB)</span>
            <input
              type="file"
              aria-label="Evidence file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </label>
        ) : null}
        <label className="field field-sm">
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
            <option value="requirement">Requirement</option>
          </select>
        </label>
        {relatedType ? (
          <label className="field field-md">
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
      <div className="row toolbar">
        <input className="search filter-input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter evidence"
          aria-label="Filter evidence"
        />
      </div>
      {evidence.isError && (
        <QueryError message={(evidence.error as Error).message} onRetry={() => void evidence.refetch()} />
      )}
      {evidence.isLoading && (
        <div className="busy" role="status" aria-busy="true">Loading evidence…</div>
      )}
      {!evidence.isLoading && !evidence.isError && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Title</th>
                <th scope="col">Kind</th>
                <th scope="col">Related</th>
                <th scope="col">Content</th>
                <th scope="col">Created</th>
                <th scope="col" />
              </tr>
            </thead>
            <tbody>
              {visible.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-row">
                    {(evidence.data ?? []).length === 0
                      ? "No evidence yet. Add a note, URL, or file citation for this model."
                      : "No evidence matches this filter."}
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
                      <td className="mono">{formatDate(row.created_at)}</td>
                      <td className="table-actions">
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
                          className="btn btn-danger"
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

/// Security requirements: the testable statements the model owes a threat, with the control that
/// answers each one and how it was verified.
function SecurityRequirements({ modelId }: { modelId: string }) {
  const qc = useQueryClient();
  const toast = useUi((s) => s.toast);
  const selectedId = useUi((s) => s.selectedId);
  const setSelectedId = useUi((s) => s.setSelectedId);
  const setFocusIds = useUi((s) => s.setFocusIds);
  const setTab = useUi((s) => s.setTab);
  const setEvidenceRelate = useUi((s) => s.setEvidenceRelate);
  const [title, setTitle] = useState("");
  const [statement, setStatement] = useState("");
  const [priority, setPriority] = useState("medium");
  const [threatId, setThreatId] = useState("");
  const [controlId, setControlId] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<RequirementEditDraft | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyDraft, setVerifyDraft] = useState<RequirementVerifyDraft | null>(null);
  const requirements = useQuery({
    queryKey: ["security-requirements", modelId],
    queryFn: () => client.securityRequirements(modelId),
  });
  const coverage = useQuery({
    queryKey: ["requirements-coverage", modelId],
    queryFn: () => client.requirementCoverage(modelId),
  });
  const threats = useQuery({ queryKey: ["threats", modelId], queryFn: () => client.threats(modelId) });
  const controls = useQuery({ queryKey: ["controls", modelId], queryFn: () => client.controls(modelId) });
  const architecture = useQuery({
    queryKey: ["architecture", modelId],
    queryFn: () => client.architecture(modelId),
  });
  const elements = architecture.data?.elements ?? [];
  const elementById = new Map(elements.map((el) => [el.id, el]));
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["security-requirements", modelId] });
    void qc.invalidateQueries({ queryKey: ["requirements-coverage", modelId] });
    void qc.invalidateQueries({ queryKey: ["risks", modelId] });
    void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
    void qc.invalidateQueries({ queryKey: ["release-gate"] });
  };
  useEffect(() => {
    if (!selectedId) return;
    document.getElementById("requirement-" + selectedId)?.scrollIntoView({ block: "nearest" });
  }, [selectedId, requirements.data]);
  const create = useMutation({
    mutationFn: () =>
      client.createSecurityRequirement(modelId, {
        title,
        statement,
        priority,
        threat_id: threatId || undefined,
        control_implementation_id: controlId || undefined,
      }),
    onSuccess: () => {
      setTitle("");
      setStatement("");
      setThreatId("");
      setControlId("");
      refresh();
      toast("Requirement added");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: PatchSecurityRequirementBody }) =>
      client.patchSecurityRequirement(id, body),
    onSuccess: (_row, vars) => {
      if (editingId === vars.id) {
        setEditingId(null);
        setEditDraft(null);
        toast("Requirement saved");
      }
      refresh();
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const verify = useMutation({
    mutationFn: ({ id, body }: { id: string; body: VerifySecurityRequirementBody }) =>
      client.verifySecurityRequirement(id, body),
    onSuccess: () => {
      setVerifyingId(null);
      setVerifyDraft(null);
      refresh();
      toast("Requirement verification recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => client.deleteSecurityRequirement(id),
    onSuccess: (_data, id) => {
      if (editingId === id) {
        setEditingId(null);
        setEditDraft(null);
      }
      if (verifyingId === id) {
        setVerifyingId(null);
        setVerifyDraft(null);
      }
      refresh();
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const coverageByCode = new Map(
    (coverage.data?.requirements ?? []).map((row) => [row.code, row]),
  );
  const threatById = new Map((threats.data ?? []).map((row) => [String(row.id), row]));
  const controlById = new Map((controls.data ?? []).map((row) => [String(row.id), row]));
  const rows = requirements.data ?? [];
  const statusChoices = (current: string) => {
    const base = ["draft", "approved", "implemented", "waived"];
    return current === "verified" ? ["verified", ...base] : base;
  };
  const openEvidence = (id: string) => {
    setEvidenceRelate({ type: "requirement", id });
    setSelectedId(id);
    setTab("evidence");
  };
  const jumpThreat = (id: string) => {
    setSelectedId(id);
    setTab("threats");
  };
  const jumpControl = (id: string) => {
    setSelectedId(id);
    setTab("controls");
  };
  const showOnCanvas = (ids: string[]) => {
    setFocusIds(ids);
    setTab("canvas");
  };
  return (
    <div className="page requirements-page">
      <h2 className="display panel-title">Security requirements</h2>
      <p className="kicker">
        Threat → requirement → control → verification. Accepting a candidate drafts one; the
        statement is what a developer builds to and a reviewer tests. A pass needs evidence linked
        to the requirement.
      </p>
      {/* The summary comes from its own request; do not state counts while the
          list itself is loading or failed to load. */}
      {coverage.data && !requirements.isLoading && !requirements.isError && (
        <p className="kicker">
          {coverage.data.summary.requirements} requirements, {coverage.data.summary.verified} verified,{" "}
          {coverage.data.summary.unsatisfied} without a verified control
          {coverage.data.summary.without_threat > 0
            ? ", " + coverage.data.summary.without_threat + " answering no threat"
            : ""}
        </p>
      )}
      {requirements.isError && (
        <QueryError
          message={(requirements.error as Error).message}
          onRetry={() => void requirements.refetch()}
        />
      )}
      <form
        className="row toolbar toolbar-end"
        onSubmit={(event) => {
          event.preventDefault();
          if (!title.trim() || !statement.trim()) {
            toast("A requirement needs a title and a statement", "error");
            return;
          }
          create.mutate();
        }}
      >
        <label className="field field-tight field-uniform" data-width="md">
          <span>Title</span>
          <input value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        <label className="field field-tight field-uniform" data-width="md">
          <span>Statement</span>
          <input value={statement} onChange={(e) => setStatement(e.target.value)} />
        </label>
        <label className="field-tight field-uniform" data-width="sm">
          <span>Priority</span>
          <select value={priority} onChange={(e) => setPriority(e.target.value)}>
            {REQUIREMENT_PRIORITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label className="field-tight field-uniform" data-width="md">
          <span>Threat</span>
          <select value={threatId} onChange={(e) => setThreatId(e.target.value)} aria-label="Linked threat">
            <option value="">None</option>
            {(threats.data ?? []).map((row) => (
              <option key={String(row.id)} value={String(row.id)}>
                {String(row.title ?? row.id)}
              </option>
            ))}
          </select>
        </label>
        <label className="field-tight field-uniform" data-width="md">
          <span>Control</span>
          <select value={controlId} onChange={(e) => setControlId(e.target.value)} aria-label="Linked control">
            <option value="">None</option>
            {(controls.data ?? []).map((row) => (
              <option key={String(row.id)} value={String(row.id)}>
                {String(row.control_id ?? row.title ?? row.id)}
              </option>
            ))}
          </select>
        </label>
        <button className="btn btn-primary" type="submit" disabled={create.isPending}>
          Add requirement
        </button>
      </form>
      {requirements.isLoading && (
        <div className="busy" role="status" aria-busy="true">
          Loading security requirements…
        </div>
      )}
      {!requirements.isLoading && !requirements.isError && rows.length === 0 && (
        <p className="empty">
          No security requirements yet. Accept a candidate, or record one the model owes.
        </p>
      )}
      {rows.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Code</th>
                <th scope="col">Statement</th>
                <th scope="col">Threat</th>
                <th scope="col">Control</th>
                <th scope="col">Status</th>
                <th scope="col">Chain</th>
                <th scope="col">Verification</th>
                <th scope="col"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const chain = coverageByCode.get(row.code);
                const threat = row.threat_id ? threatById.get(String(row.threat_id)) : undefined;
                const control = row.control_implementation_id
                  ? controlById.get(String(row.control_implementation_id))
                  : undefined;
                const evidenceCount = chain?.evidence_count ?? 0;
                const linkedElementIds = parseRequirementElementIds(row.element_ids_json);
                const linkedElementNames = linkedElementIds.map(
                  (id) => elementById.get(id)?.name ?? id,
                );
                const isEditing = editingId === row.id && editDraft !== null;
                const isVerifying = verifyingId === row.id && verifyDraft !== null;
                const passBlocked = isVerifying && verifyDraft.result === "pass" && evidenceCount < 1;
                return (
                  <Fragment key={row.id}>
                    <tr
                      id={"requirement-" + row.id}
                      data-selected={selectedId === row.id ? "true" : undefined}
                    >
                      <td>
                        <div className="stack-sm">
                          <span>{row.code}</span>
                          <span className={"chip chip-" + row.priority}>{row.priority}</span>
                        </div>
                      </td>
                      <td>
                        <strong>{row.title}</strong>
                        <p className="kicker">{row.statement}</p>
                        {row.rationale && <p className="kicker">Rationale: {row.rationale}</p>}
                        {linkedElementNames.length > 0 && (
                          <p className="kicker">Elements: {linkedElementNames.join(", ")}</p>
                        )}
                      </td>
                      <td>
                        {threat ? (
                          <button className="btn btn-link" type="button" onClick={() => jumpThreat(String(threat.id))}>
                            {String(threat.title ?? threat.id)}
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>
                        {control ? (
                          <button
                            className="btn btn-link"
                            type="button"
                            onClick={() => jumpControl(String(control.id))}
                          >
                            {String(control.control_id ?? control.id)}
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>
                        <select
                          aria-label={"Status of " + row.code}
                          value={row.status}
                          onChange={(e) => patch.mutate({ id: row.id, body: { status: e.target.value } })}
                        >
                          {statusChoices(row.status).map((value) => (
                            <option key={value} value={value}>
                              {prettyStatus(value)}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        {chain?.has_control ? (
                          <span className={"chip " + (chain.verified_controls > 0 ? "chip-ok" : "chip-warning")}>
                            {chain.verified_controls > 0 ? "control verified" : "control pending"}
                          </span>
                        ) : (
                          <span className="chip chip-high">no control</span>
                        )}
                        <p className="kicker">
                          {evidenceCount > 0 ? evidenceCount + " evidence" : "no evidence"}
                        </p>
                      </td>
                      <td>
                        {row.verification_method ? prettyStatus(row.verification_method) : "—"}
                        {row.verification_procedure && (
                          <p className="kicker">{row.verification_procedure}</p>
                        )}
                        {row.verified_at && <p className="kicker">{formatDateTime(row.verified_at)}</p>}
                      </td>
                      <td className="table-actions">
                        {linkedElementIds.length > 0 && (
                          <button
                            className="btn"
                            type="button"
                            onClick={() => showOnCanvas(linkedElementIds)}
                          >
                            Show on canvas
                          </button>
                        )}
                        <button
                          className="btn"
                          type="button"
                          onClick={() => {
                            if (isEditing) {
                              setEditingId(null);
                              setEditDraft(null);
                            } else {
                              setVerifyingId(null);
                              setVerifyDraft(null);
                              setEditingId(row.id);
                              setEditDraft(requirementEditDraft(row));
                            }
                          }}
                        >
                          {isEditing ? "Close" : "Edit"}
                        </button>
                        <button
                          className="btn"
                          type="button"
                          onClick={() => {
                            if (isVerifying) {
                              setVerifyingId(null);
                              setVerifyDraft(null);
                            } else {
                              setEditingId(null);
                              setEditDraft(null);
                              setVerifyingId(row.id);
                              setVerifyDraft(requirementVerifyDraft(row, evidenceCount));
                            }
                          }}
                        >
                          {isVerifying ? "Close" : "Verify"}
                        </button>
                        <button className="btn" type="button" onClick={() => openEvidence(row.id)}>
                          Evidence
                        </button>
                        <button
                          className="btn btn-danger"
                          type="button"
                          disabled={remove.isPending}
                          onClick={() => remove.mutate(row.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                    {isEditing && editDraft && (
                      <tr className="requirement-editor-row">
                        <td colSpan={8}>
                          <form
                            className="requirement-editor stack"
                            aria-label={"Edit " + row.code}
                            onSubmit={(event) => {
                              event.preventDefault();
                              if (!editDraft.title.trim() || !editDraft.statement.trim()) {
                                toast("A requirement needs a title and a statement", "error");
                                return;
                              }
                              patch.mutate({ id: row.id, body: buildRequirementPatch(editDraft) });
                            }}
                          >
                            <div className="row">
                              <label className="field field-flex-2">
                                <span>Title</span>
                                <input
                                  aria-label={"Edit title of " + row.code}
                                  value={editDraft.title}
                                  onChange={(e) =>
                                    setEditDraft({ ...editDraft, title: e.target.value })
                                  }
                                />
                              </label>
                              <label className="field-tight field-uniform" data-width="sm">
                                <span>Priority</span>
                                <select
                                  aria-label={"Edit priority of " + row.code}
                                  value={editDraft.priority}
                                  onChange={(e) =>
                                    setEditDraft({ ...editDraft, priority: e.target.value })
                                  }
                                >
                                  {REQUIREMENT_PRIORITIES.map((value) => (
                                    <option key={value} value={value}>
                                      {value}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="field-tight field-uniform" data-width="md">
                                <span>Threat</span>
                                <select
                                  aria-label={"Edit threat of " + row.code}
                                  value={editDraft.threatId}
                                  onChange={(e) =>
                                    setEditDraft({ ...editDraft, threatId: e.target.value })
                                  }
                                >
                                  <option value="">None</option>
                                  {(threats.data ?? []).map((t) => (
                                    <option key={String(t.id)} value={String(t.id)}>
                                      {String(t.title ?? t.id)}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="field-tight field-uniform" data-width="md">
                                <span>Control</span>
                                <select
                                  aria-label={"Edit control of " + row.code}
                                  value={editDraft.controlImplementationId}
                                  onChange={(e) =>
                                    setEditDraft({
                                      ...editDraft,
                                      controlImplementationId: e.target.value,
                                    })
                                  }
                                >
                                  <option value="">None</option>
                                  {(controls.data ?? []).map((c) => (
                                    <option key={String(c.id)} value={String(c.id)}>
                                      {String(c.control_id ?? c.title ?? c.id)}
                                    </option>
                                  ))}
                                </select>
                              </label>
                            </div>
                            <label className="field">
                              <span>Statement</span>
                              <textarea
                                aria-label={"Edit statement of " + row.code}
                                rows={2}
                                value={editDraft.statement}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, statement: e.target.value })
                                }
                              />
                            </label>
                            <label className="field">
                              <span>Rationale</span>
                              <textarea
                                aria-label={"Edit rationale of " + row.code}
                                rows={2}
                                value={editDraft.rationale}
                                onChange={(e) =>
                                  setEditDraft({ ...editDraft, rationale: e.target.value })
                                }
                              />
                            </label>
                            <div className="row">
                              <label className="field-tight field-uniform" data-width="md">
                                <span>Verification method</span>
                                <select
                                  aria-label={"Edit verification method of " + row.code}
                                  value={editDraft.verificationMethod}
                                  onChange={(e) =>
                                    setEditDraft({
                                      ...editDraft,
                                      verificationMethod: e.target.value,
                                    })
                                  }
                                >
                                  <option value="">None</option>
                                  {REQUIREMENT_VERIFICATION_METHODS.map((value) => (
                                    <option key={value} value={value}>
                                      {prettyStatus(value)}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="field field-flex-2">
                                <span>Verification procedure</span>
                                <textarea
                                  aria-label={"Edit verification procedure of " + row.code}
                                  rows={2}
                                  value={editDraft.verificationProcedure}
                                  onChange={(e) =>
                                    setEditDraft({
                                      ...editDraft,
                                      verificationProcedure: e.target.value,
                                    })
                                  }
                                />
                              </label>
                            </div>
                            <div className="stack-sm">
                              <span className="kicker">Architecture elements</span>
                              {elements.length === 0 ? (
                                <p className="kicker">No architecture elements in this model yet.</p>
                              ) : (
                                <div
                                  className="row-sm"
                                  role="group"
                                  aria-label={"Architecture elements for " + row.code}
                                >
                                  {elements.map((el) => (
                                    <label key={el.id} className="check">
                                      <input
                                        type="checkbox"
                                        checked={editDraft.elementIds.includes(el.id)}
                                        onChange={() =>
                                          setEditDraft({
                                            ...editDraft,
                                            elementIds: toggleElementId(editDraft.elementIds, el.id),
                                          })
                                        }
                                      />
                                      {el.name}
                                    </label>
                                  ))}
                                </div>
                              )}
                            </div>
                            <div className="row-sm">
                              <button
                                className="btn btn-primary"
                                type="submit"
                                disabled={patch.isPending}
                              >
                                Save requirement
                              </button>
                              <button
                                className="btn"
                                type="button"
                                onClick={() => {
                                  setEditingId(null);
                                  setEditDraft(null);
                                }}
                              >
                                Cancel
                              </button>
                            </div>
                          </form>
                        </td>
                      </tr>
                    )}
                    {isVerifying && verifyDraft && (
                      <tr className="requirement-editor-row">
                        <td colSpan={8}>
                          <form
                            className="requirement-editor stack"
                            aria-label={"Verify " + row.code}
                            onSubmit={(event) => {
                              event.preventDefault();
                              if (passBlocked) {
                                toast("Pass requires evidence linked to this requirement", "error");
                                return;
                              }
                              verify.mutate({
                                id: row.id,
                                body: buildRequirementVerifyBody(verifyDraft),
                              });
                            }}
                          >
                            <div className="row">
                              <label className="field-tight field-uniform" data-width="sm">
                                <span>Result</span>
                                <select
                                  aria-label={"Verification result for " + row.code}
                                  value={verifyDraft.result}
                                  onChange={(e) =>
                                    setVerifyDraft({ ...verifyDraft, result: e.target.value })
                                  }
                                >
                                  {REQUIREMENT_VERIFICATION_RESULTS.map((value) => (
                                    <option key={value} value={value}>
                                      {prettyStatus(value)}
                                    </option>
                                  ))}
                                </select>
                              </label>
                              <label className="field-tight field-uniform" data-width="md">
                                <span>Method</span>
                                <select
                                  aria-label={"Verification method for " + row.code}
                                  value={verifyDraft.method}
                                  onChange={(e) =>
                                    setVerifyDraft({ ...verifyDraft, method: e.target.value })
                                  }
                                >
                                  <option value="">None</option>
                                  {REQUIREMENT_VERIFICATION_METHODS.map((value) => (
                                    <option key={value} value={value}>
                                      {prettyStatus(value)}
                                    </option>
                                  ))}
                                </select>
                              </label>
                            </div>
                            <label className="field">
                              <span>Procedure</span>
                              <textarea
                                aria-label={"Verification procedure for " + row.code}
                                rows={2}
                                value={verifyDraft.procedure}
                                onChange={(e) =>
                                  setVerifyDraft({ ...verifyDraft, procedure: e.target.value })
                                }
                              />
                            </label>
                            <label className="field">
                              <span>Notes</span>
                              <textarea
                                aria-label={"Verification notes for " + row.code}
                                rows={2}
                                value={verifyDraft.notes}
                                onChange={(e) =>
                                  setVerifyDraft({ ...verifyDraft, notes: e.target.value })
                                }
                              />
                            </label>
                            {passBlocked && (
                              <p className="kicker">
                                A pass needs evidence linked to this requirement first.{" "}
                                <button
                                  className="btn btn-link"
                                  type="button"
                                  onClick={() => openEvidence(row.id)}
                                >
                                  Attach evidence
                                </button>
                              </p>
                            )}
                            <div className="row-sm">
                              <button
                                className="btn btn-primary"
                                type="submit"
                                disabled={verify.isPending || passBlocked}
                              >
                                Record verification
                              </button>
                              <button
                                className="btn"
                                type="button"
                                onClick={() => {
                                  setVerifyingId(null);
                                  setVerifyDraft(null);
                                }}
                              >
                                Cancel
                              </button>
                            </div>
                          </form>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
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
  const [assetKind, setAssetKind] = useState("data");
  const [dataName, setDataName] = useState("");
  const [dataSensitivity, setDataSensitivity] = useState("high");
  const [dataKind, setDataKind] = useState("data");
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
        asset_class: assetKind,
      }),
    onSuccess: () => {
      setAssetName("");
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Asset recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const createData = useMutation({
    mutationFn: () =>
      client.createDataObject(modelId, {
        name: dataName.trim(),
        sensitivity: dataSensitivity.trim() || undefined,
        asset_class: dataKind,
      }),
    onSuccess: () => {
      setDataName("");
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Data object recorded");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const removeAsset = useMutation({
    mutationFn: (id: string) => client.deleteAsset(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Asset removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const removeData = useMutation({
    mutationFn: (id: string) => client.deleteDataObject(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Data object removed");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const linkAsset = useMutation({
    mutationFn: ({ id, elementIds }: { id: string; elementIds: string[] }) =>
      client.patchAsset(id, { element_ids: elementIds }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Asset linked to architecture");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  // Class and CIA are edited on an existing row, not only at creation.
  const patchAsset = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      client.patchAsset(id, body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["assets", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const patchData = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      client.patchDataObject(id, body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const linkData = useMutation({
    mutationFn: ({ id, elementIds }: { id: string; elementIds: string[] }) =>
      client.patchDataObject(id, { element_ids: elementIds }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["data-objects", modelId] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      toast("Data object linked to architecture");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  return (
    <div className="workspace-body">
      <div className="page">
        <h2 className="display panel-title">
          Assets
        </h2>
        <p className="kicker">
          Business assets in scope for this threat model — link them to canvas elements when known.
        </p>
        <div className="row toolbar">
          <input className="search filter-input"
            value={assetName}
            onChange={(e) => setAssetName(e.target.value)}
            placeholder="Asset name"
            aria-label="Asset name"
          />
          <select
            value={assetKind}
            onChange={(e) => setAssetKind(e.target.value)}
            aria-label="Asset class"
          >
            {["data", "service", "credential", "privilege", "key", "infrastructure", "third_party"].map(
              (value) => (
                <option key={value} value={value}>
                  {prettyStatus(value)}
                </option>
              ),
            )}
          </select>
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
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Class</th>
                <th scope="col">Classification</th>
                <th scope="col">CIA</th>
                <th scope="col">Linked elements</th>
                <th scope="col"></th>
              </tr>
            </thead>
            <tbody>
              {assets.isLoading && (
                <tr>
                  <td colSpan={6} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading assets…</span>
                  </td>
                </tr>
              )}
              {!assets.isLoading && !assets.isError && (assets.data ?? []).length === 0 && (
                <tr>
                  <td colSpan={6} className="empty-row">No assets yet. Record what you are protecting.</td>
                </tr>
              )}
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
                    <td>
                      <select
                        aria-label={`Class of ${String(row.name)}`}
                        value={String(row.asset_class ?? "")}
                        onChange={(e) =>
                          patchAsset.mutate({ id: assetId, body: { asset_class: e.target.value } })
                        }
                      >
                        <option value="">unset</option>
                        {["data", "service", "credential", "privilege", "key", "infrastructure", "third_party"].map(
                          (value) => (
                            <option key={value} value={value}>
                              {prettyStatus(value)}
                            </option>
                          ),
                        )}
                      </select>
                    </td>
                    <td className="mono">{String(row.classification ?? "—")}</td>
                    <td>
                      <div className="row-sm">
                        {(["confidentiality", "integrity", "availability"] as const).map((axis) => (
                          <select
                            key={axis}
                            aria-label={`${axis} of ${String(row.name)}`}
                            title={axis}
                            value={String(row[axis] ?? "")}
                            onChange={(e) =>
                              patchAsset.mutate({ id: assetId, body: { [axis]: e.target.value } })
                            }
                          >
                            <option value="">—</option>
                            <option value="low">low</option>
                            <option value="medium">medium</option>
                            <option value="high">high</option>
                          </select>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="stack-sm">
                        <span className="mono">{linkedNames || "—"}</span>
                        <div className="row-sm">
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
                        className="btn btn-danger"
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

        <h2 className="display panel-title-sub">
          Data objects
        </h2>
        <p className="kicker">Sensitive data types that may flow through the architecture — link them to components or stores.</p>
        <div className="row toolbar">
          <input className="search filter-input"
            value={dataName}
            onChange={(e) => setDataName(e.target.value)}
            placeholder="Data object name"
            aria-label="Data object name"
          />
          <select
            value={dataKind}
            onChange={(e) => setDataKind(e.target.value)}
            aria-label="Data object class"
          >
            {["data", "service", "credential", "privilege", "key", "infrastructure", "third_party"].map(
              (value) => (
                <option key={value} value={value}>
                  {prettyStatus(value)}
                </option>
              ),
            )}
          </select>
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
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Class</th>
                <th scope="col">Sensitivity</th>
                <th scope="col">CIA</th>
                <th scope="col">Linked elements</th>
                <th scope="col"></th>
              </tr>
            </thead>
            <tbody>
              {dataObjects.isLoading && (
                <tr>
                  <td colSpan={6} className="empty-row">
                    <span className="busy" role="status" aria-busy="true">Loading data objects…</span>
                  </td>
                </tr>
              )}
              {!dataObjects.isLoading && !dataObjects.isError && (dataObjects.data ?? []).length === 0 && (
                <tr>
                  <td colSpan={6} className="empty-row">No data objects yet. Name the data categories at risk.</td>
                </tr>
              )}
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
                    <td>
                      <select
                        aria-label={`Class of ${String(row.name)}`}
                        value={String(row.asset_class ?? "")}
                        onChange={(e) =>
                          patchData.mutate({ id: dataId, body: { asset_class: e.target.value } })
                        }
                      >
                        <option value="">unset</option>
                        {["data", "service", "credential", "privilege", "key", "infrastructure", "third_party"].map(
                          (value) => (
                            <option key={value} value={value}>
                              {prettyStatus(value)}
                            </option>
                          ),
                        )}
                      </select>
                    </td>
                    <td className="mono">{String(row.sensitivity ?? "—")}</td>
                    <td>
                      <div className="row-sm">
                        {(["confidentiality", "integrity", "availability"] as const).map((axis) => (
                          <select
                            key={axis}
                            aria-label={`${axis} of ${String(row.name)}`}
                            title={axis}
                            value={String(row[axis] ?? "")}
                            onChange={(e) =>
                              patchData.mutate({ id: dataId, body: { [axis]: e.target.value } })
                            }
                          >
                            <option value="">—</option>
                            <option value="low">low</option>
                            <option value="medium">medium</option>
                            <option value="high">high</option>
                          </select>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="stack-sm">
                        <span className="mono">{linkedNames || "—"}</span>
                        <div className="row-sm">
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
                        className="btn btn-danger"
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
  const rememberedCanvasSelection = useUi((s) => s.canvasSelectionIds);
  const canvasSelectionModelId = useUi((s) => s.canvasSelectionModelId);
  const canvasSelectionIds = canvasSelectionForModel(
    rememberedCanvasSelection,
    canvasSelectionModelId,
    modelId,
  );
  // null follows the canvas selection until the analyst changes the picker.
  const [libraryElements, setLibraryElements] = useState<string[] | null>(null);
  // A picker changed in one model must not carry that model's element ids into another model.
  useEffect(() => {
    setLibraryElements(null);
  }, [modelId]);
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
    onError: (err: Error) => toast(err.message, "error"),
  });
  const addThreat = useMutation({
    mutationFn: (id: string) =>
      client.createThreat(modelId, {
        library_id: id,
        affected_element_ids: libraryPicked.length > 0 ? libraryPicked : undefined,
      }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["threats", modelId] });
      void qc.invalidateQueries({ queryKey: ["scenarios", modelId] });
      void qc.invalidateQueries({ queryKey: ["risks", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["findings", modelId] });
      void qc.invalidateQueries({ queryKey: ["remediation", modelId] });
      void qc.invalidateQueries({ queryKey: ["evidence", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      void qc.invalidateQueries({ queryKey: ["remodel-signals"] });
      setSelectedId(String(row.id));
      setTab("threats");
      toast("Threat added from library");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const addControl = useMutation({
    mutationFn: (controlId: string) => client.createControl(modelId, { control_id: controlId }),
    onSuccess: (row) => {
      void qc.invalidateQueries({ queryKey: ["controls", modelId] });
      void qc.invalidateQueries({ queryKey: ["treatment-coverage", modelId] });
      void qc.invalidateQueries({ queryKey: ["release-gate"] });
      setSelectedId(String(row.id));
      setTab("controls");
      toast("Control added to this model");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });
  const elementOptions = architecture.data?.elements ?? [];
  const libraryPicked =
    libraryElements ?? defaultElementSelection(canvasSelectionIds, elementOptions);
  return (
    <div className="page">
      <h2 className="display panel-title">
        Threat library
      </h2>
      <p className="kicker">
        Showing global, organization, and this project&apos;s library items. Add to the model creates a formal threat
        plus scenario, risk, finding, and remediation.
      </p>
      {threats.isError && (
        <QueryError message={(threats.error as Error).message} onRetry={() => void threats.refetch()} />
      )}
      {controls.isError && (
        <QueryError message={(controls.error as Error).message} onRetry={() => void controls.refetch()} />
      )}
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
          className="search field-sm"
          value={libraryId}
          onChange={(e) => setLibraryId(e.target.value)}
          aria-label="Project library id"
          placeholder="library id"
        />
        <input
          className="search field-md"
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
      <ThreatElementPicker
        label="Architecture elements for library threats"
        elements={elementOptions}
        selected={libraryPicked}
        onChange={setLibraryElements}
        hint="Linked to each library threat added to the model. Starts from the elements selected on the canvas."
      />
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Scope</th>
            <th scope="col">Severity</th>
            <th scope="col">STRIDE</th>
            <th scope="col">Taxonomy</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {threats.isLoading && (
            <tr>
              <td colSpan={6} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading threat library…</span>
              </td>
            </tr>
          )}
          {!threats.isLoading && !threats.isError && (threats.data ?? []).length === 0 && (
            <tr>
              <td colSpan={6} className="empty-row">No threat library items are visible to this project.</td>
            </tr>
          )}
          {(threats.data ?? []).map((t) => (
            <tr key={String(t.id ?? t.library_id)}>
              <td>{String(t.name)}</td>
              <td>{String(t.scope ?? "global")}</td>
              <td>{String(t.severity)}</td>
              <td>{String(t.stride)}</td>
              <td className="mono">
                {formatTaxonomy(t)}
              </td>
              <td className="table-actions">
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
      </div>
      <h2 className="display panel-title">
        Control catalog
      </h2>
      <p className="kicker">Add a catalog control as an implementation on this threat model, then verify it under Controls.</p>
      <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Control</th>
            <th scope="col">Description</th>
            <th scope="col">Evidence required</th>
            <th scope="col">Taxonomy</th>
            <th scope="col" />
          </tr>
        </thead>
        <tbody>
          {controls.isLoading && (
            <tr>
              <td colSpan={5} className="empty-row">
                <span className="busy" role="status" aria-busy="true">Loading control catalog…</span>
              </td>
            </tr>
          )}
          {!controls.isLoading && !controls.isError && (controls.data ?? []).length === 0 && (
            <tr>
              <td colSpan={5} className="empty-row">No catalog controls available.</td>
            </tr>
          )}
          {(controls.data ?? []).map((c) => (
            <tr key={String(c.control_id)}>
              <td>{String(c.name ?? c.control_id)}</td>
              <td>{String(c.description ?? "")}</td>
              <td>{String(c.evidence_requirements ?? "")}</td>
              <td className="mono">
                {formatTaxonomy(c)}
              </td>
              <td className="table-actions">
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
    </div>
  );
}
