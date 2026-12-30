import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name: string) => readFileSync(join(dir, name), "utf8");
const findingsLayout = read("FindingsCenterPage.tsx");
const findingSections = read("findings/sections.ts");
const candidatesSection = read("findings/CandidatesSection.tsx");
const controlsSection = read("findings/ControlsSection.tsx");
const risksSection = read("findings/RisksSection.tsx");
const findingsSection = read("findings/FindingsSection.tsx");
const remediationSection = read("findings/RemediationSection.tsx");
const findingsPage = [
  findingsLayout,
  findingSections,
  candidatesSection,
  controlsSection,
  risksSection,
  findingsSection,
  remediationSection,
].join("\n");
const projects = read("ProjectsPage.tsx");
const workspace = read("WorkspacePage.tsx");

describe("Findings Center queues", () => {
  it("gives each queue its own route and deep-links every row to the model", () => {
    // One page per queue: the anchors these queues used to be are now routes.
    expect(findingsLayout).toContain("useParams");
    expect(findingsLayout).toContain("FINDING_SECTIONS.map");
    expect(findingsLayout).toContain('aria-label="Findings sections"');
    expect(findingsLayout).toMatch(/<Navigate to=\{`\/findings\/\$\{DEFAULT_FINDING_SECTION\}`\} replace \/>/);
    expect(findingSections).toContain('id: "candidates"');
    expect(findingSections).toContain('id: "controls"');
    expect(findingSections).toContain('id: "findings"');
    expect(findingSections).toContain('id: "risks"');
    expect(findingSections).toContain('id: "remediation"');
    // Every registered queue needs a body, or it renders blank.
    for (const queue of ["candidates", "controls", "risks", "findings", "remediation"]) {
      expect(findingsLayout, `${queue} has no body`).toContain(`${queue}: <`);
    }
    // Candidate review stays on the model; the center only points at it.
    expect(findingsPage).toContain("candidatesInbox");
    expect(findingsPage).toContain("controlsInbox");
    expect(findingsPage).toContain("risksInbox");
    expect(findingsPage).toContain("candidateReviewHref");
    expect(findingsPage).toContain("controlWorkspaceHref");
    expect(findingsPage).toContain("remediationWorkspaceHref");
    expect(findingsPage).toContain("findingWorkspaceHref");
    expect(findingsPage).toContain("riskWorkspaceHref");
    expect(findingsPage).not.toMatch(/\b(accept|reject|suppress)\b/i);
  });

  it("lists pending candidates above findings and keeps the assignee readable", () => {
    expect(candidatesSection).toContain("No candidates waiting for review.");
    expect(candidatesSection).toContain("Candidate assignee filter");
    expect(candidatesSection).toContain("Assignee");
    expect(candidatesSection).toContain("row.assignee");
    expect(candidatesSection).toContain("Open");
    expect(controlsSection).toContain("No controls waiting for verification.");
    expect(risksSection).toContain("No open risks waiting for treatment, and no expired acceptances.");
    expect(findingsSection).toContain("Finding status filter");
    expect(findingsSection).toContain("No findings match this filter.");
    expect(remediationSection).toContain("No unfinished remediation tasks.");
    expect(remediationSection).toContain("isUnfinishedRemediation");
    expect(remediationSection).toContain("prettyStatus");
    expect(findingsSection).toContain('useState("unfinished")');
    expect(findingsSection).toContain('option value="unfinished"');
    expect(findingSections).toContain("Unfinished tasks (open and in progress)");
    expect(findingSections).toContain("defaulting to unfinished");
    // The queue order lives in the registry, which the layout renders as-is.
    expect(findingSections.indexOf('id: "candidates"')).toBeLessThan(findingSections.indexOf('id: "controls"'));
    expect(findingSections.indexOf('id: "controls"')).toBeLessThan(findingSections.indexOf('id: "findings"'));
    expect(findingSections.indexOf('id: "findings"')).toBeLessThan(findingSections.indexOf('id: "remediation"'));
  });
});

describe("Projects model access", () => {
  it("grants a role that applies to one threat model", () => {
    expect(projects).toContain("addModelMember");
    expect(projects).toContain("Model access");
    expect(projects).toContain("Grant model role");
    expect(projects).toContain("Revoke model role");
  });
});

describe("Workspace references", () => {
  it("records an external link against a model record", () => {
    expect(workspace).toContain("createReference");
    expect(workspace).toContain("Record reference");
    expect(workspace).toContain("Remove reference");
    expect(workspace).toContain("No external references on this model yet.");
    expect(workspace).toContain("Reference related record");
    expect(workspace).not.toContain("Reference record id");
  });
});

describe("Workspace analysis results", () => {
  it("lists the latest run's recorded and skipped hits", () => {
    expect(workspace).toContain("analysisResults");
    expect(workspace).toContain("Latest run results");
    expect(workspace).toContain("Skipped by exception");
    expect(workspace).toContain("This run recorded no rule hits.");
  });
});

describe("Workspace model audit", () => {
  it("lists audit events for the open model", () => {
    expect(workspace).toContain("modelAudit");
    expect(workspace).toContain("Audit action filter");
    expect(workspace).toContain("Audit resource type filter");
    expect(workspace).toContain("No audit events for this threat model yet.");
  });
});

describe("Workspace evidence selection", () => {
  it("highlights evidence selected from the query string", () => {
    expect(workspace).toContain("id={`evidence-${rowId}`}");
    expect(workspace).toContain("data-selected");
  });

  it("links evidence to every allowed related record type", () => {
    expect(workspace).toContain('option value="scenario">Scenario</option>');
    expect(workspace).toContain('option value="risk">Risk</option>');
    expect(workspace).toContain('option value="finding">Finding</option>');
    expect(workspace).toContain('option value="candidate">Candidate</option>');
    expect(workspace).toContain('option value="remediation">Remediation</option>');
    expect(workspace).toContain('option value="requirement">Requirement</option>');
    expect(workspace).toContain(
      "Cite notes, URLs, or uploaded files against threats, scenarios, risks, controls, findings, candidates, remediation, or requirements.",
    );
  });
});

describe("Workspace activity comments", () => {
  it("can attach a comment to an existing model record", () => {
    expect(workspace).toContain("Comment related type");
    expect(workspace).toContain("related_type: relatedType || undefined");
    expect(workspace).toContain("related_id: relatedId.trim() || undefined");
  });
});

describe("Workspace stored reports", () => {
  it("reopens a generated report from the history table", () => {
    expect(workspace).toContain("storedReport");
    expect(workspace).toContain("Open stored report");
    expect(workspace).toContain("Download opened report");
  });
});

describe("Workspace review record selection", () => {
  it("highlights the comment and reference opened from search", () => {
    expect(workspace).toContain("`comment-${id}`");
    expect(workspace).toContain("id={`reference-${rowId}`}");
    expect(workspace).toContain("id={`exception-${String(row.id)}`}");
    expect(workspace).toContain("item.open_id");
  });
});

describe("Projects work hint", () => {
  it("links candidate, finding, and remediation counts to Findings hashes", () => {
    expect(projects).toContain("inboxWorkHint");
    expect(projects).toContain("workHint.href");
    expect(projects).not.toContain("/work");
  });
});

describe("Workspace selected query", () => {
  it("applies selected from the query string to selectedId", () => {
    expect(workspace).toContain('searchParams.get("selected")');
    expect(workspace).toContain("selectedQueryValue");
    expect(workspace).toContain("setSelectedId(selected)");
  });
});

describe("Workspace control verification", () => {
  it("refuses pass until catalog evidence is linked to the control", () => {
    expect(workspace).toContain("Pass requires evidence linked to this control.");
    expect(workspace).toContain("passBlocked");
    expect(workspace).toContain('related_type ?? "") === "control"');
  });
});

describe("Workspace candidate review edits", () => {
  it("patches severity and assignee and bulk-reviews selected rows", () => {
    expect(workspace).toContain("patchCandidate");
    expect(workspace).toContain("bulkReview");
    expect(workspace).toContain("Suppression expires");
    expect(workspace).toContain("suppression_expires_at");
    expect(workspace).toContain("aria-label=\"Select candidate\"");
    expect(workspace).toContain("Accept selected");
    expect(workspace).toContain("Accepting creates a formal threat, scenario, risk, finding, remediation task");
    expect(workspace).toContain("Assignee");
    expect(workspace).toContain("CANDIDATE_SEVERITIES");
  });
});

describe("Workspace analysis policy", () => {
  it("puts policy from the Runs tab", () => {
    expect(workspace).toContain('id="analysis-policy"');
    expect(workspace).toContain("putAnalysisPolicy");
    expect(workspace).toContain("Analyze on save");
    expect(workspace).toContain("Analyze on publish");
    expect(workspace).toContain("scheduleOptions");
    expect(workspace).toContain("Automatic Analyze uses the same rule packs as the Analyze button");
  });
});

describe("Workspace import draft", () => {
  it("reviews a pending import before committing architecture", () => {
    expect(workspace).toContain('id="import-draft"');
    expect(workspace).toContain("commitImportDraft");
    expect(workspace).toContain("discardImportDraft");
    expect(workspace).toContain("Commit architecture");
    expect(workspace).toContain("Discard draft");
    expect(workspace).toContain("Live architecture is unchanged until you commit");
    expect(workspace).toContain("Import draft ready to review");
    expect(workspace).not.toContain("Architecture imported");
    expect(workspace).toContain(
      "applyArchitectureImportAccept",
    );
  });
});

describe("Workspace SARIF import", () => {
  it("imports scanner findings without treating them as threats", () => {
    expect(workspace).toContain("importSarif");
    expect(workspace).toContain("Import SARIF");
    expect(workspace).toContain("Findings come from accepted threats or SARIF import.");
    expect(workspace).toContain(".sarif,.json,application/json,application/sarif+json");
  });
});

describe("Workspace tab groups", () => {
  it("pins Assets with its own divider and puts More in that last group", () => {
    // The strip reads: Canvas/Review | the record chain | Assets More.
    expect(workspace).toContain('{ id: "assets", label: "Assets", breakBefore: true },');
    expect(workspace).not.toContain('{ id: "assets", label: "Assets", overflow: true }');
    // Dividers are declared per tab through `breakBefore`, so the More control that
    // follows Assets is not fenced off from it by a hand-placed rule.
    expect(workspace.match(/className="tab-break"/g) ?? []).toHaveLength(1);
  });
});

describe("Workspace ATT&CK matrix", () => {
  it("exports Navigator coverage from the overflow tab", () => {
    expect(workspace).toContain('id="attack-matrix"');
    expect(workspace).toContain("attackCoverage");
    expect(workspace).toContain("Export Navigator");
    expect(workspace).toContain('id: "attack"');
  });
});

describe("Workspace risk scoring", () => {
  it("offers a form per scoring method rather than a single likelihood/impact pair", () => {
    // DREAD, CVSS v3.1 and Likelihood x Impact all score risks; the tab renders whichever the
    // active model declares and submits that method's breakdown.
    expect(workspace).toContain("ScoringForm");
    expect(workspace).toContain("riskBreakdownValid");
    expect(workspace).toContain("blankBreakdown");
    expect(workspace).toContain("CVSS31_METRICS");
    expect(workspace).toContain("breakdownSummary");
    expect(workspace).toContain("DREAD_FACTORS");
    expect(workspace).not.toContain("RiskMatrix");
  });

  it("narrows the risk table to what blocks the release and to one scoring method", () => {
    // A mixed-method model is the normal case after an organization switches default models, and
    // the rows that matter before a release are the open high ones, so the table is read that way
    // instead of all at once. `riskBlocksRelease` mirrors the gate's own list of settled statuses.
    expect(workspace).toContain("filterRisks");
    expect(workspace).toContain("riskBlocksRelease");
    expect(workspace).toContain("riskMethodsPresent");
    expect(workspace).toContain('aria-label="Filter risks to the ones blocking the release"');
    expect(workspace).toContain('aria-label="Filter risks by scoring method"');
    expect(workspace).toContain("Clear filters");
  });

  it("accepts a pasted CVSS vector instead of eight hand-picked metrics", () => {
    expect(workspace).toContain("cvssControls");
    expect(workspace).toContain("parseCvssVector");
    expect(workspace).toContain('aria-label="Paste a CVSS vector"');
  });

  it("turns each release blocker into a link to the record it names", () => {
    // The gate reports a record id per blocker, so the chip lists them and each one opens the tab
    // that holds it instead of leaving the reader to search for the title.
    expect(workspace).toContain("gateBlockerTarget");
    expect(workspace).toContain("openBlocker");
    // The approved-state wording ("N release blocker(s)") now lives in the status-aware badge.
    expect(workspace).toContain("releaseGateBadge");
    expect(read("../lib/gate-policy.ts")).toContain("release blocker");
  });

  it("can score a stale risk again after the organization changes its model", () => {
    // An override keeps the risk's own method, so a risk left on the old method cannot be
    // overridden at all: the inspector has to offer re-scoring with any visible model.
    expect(workspace).toContain("rescoreRisk");
    expect(workspace).toContain("rescoreShape");
    expect(workspace).toContain("riskModelsById");
    expect(workspace).toContain('aria-label="Model to score this risk again with"');
    expect(workspace).toContain("Score again");
    expect(workspace).toContain("cannot be overridden until it is scored again");
  });

  it("lets the model's own release policy be edited", () => {
    // The bar a release has to clear used to live in a query string, so a team could not store it
    // and the publish transition always judged with the platform default.
    expect(workspace).toContain("GatePolicyPanel");
    expect(workspace).toContain("parseGatePolicy");
    expect(workspace).toContain("gatePolicySummary");
    expect(workspace).toContain('aria-label="Gate risk level"');
    expect(workspace).toContain("Restore platform defaults");
  });

  it("orders the risk table and attaches a risk to a threat", () => {
    // The API returns worst-score-first, which is not every question a reader has; and a risk can
    // hang off a threat directly, not only off a scenario.
    expect(workspace).toContain("sortRisks");
    expect(workspace).toContain("defaultSortDirection");
    expect(workspace).toContain('aria-label="Order risks by"');
    expect(workspace).toContain('aria-label="Reverse the risk order"');
    expect(workspace).toContain('aria-label="Risk threat"');
    expect(workspace).toContain("A scenario belongs to one threat");
  });

  it("orders the risk table from its column headers", () => {
    // The ordering is discoverable from the column it applies to, and the active column says so
    // with aria-sort rather than only with a caret.
    expect(workspace).toContain("sortHeader");
    expect(workspace).toContain("aria-sort");
    expect(workspace).toContain('className="sort-header"');
  });

  it("states the unit of the release policy's numeric floor", () => {
    // The same number is a DREAD total, a CVSS score in tenths, or a matrix product, so the form
    // says which one the active model uses.
    expect(workspace).toContain("gateScoreUnit");
    expect(workspace).toContain("activeRiskMethod");
  });

  it("opens a risk's scenario from the risk table", () => {
    // A scenario is a record of its own, and the table only named it: the reader had to find it by
    // hand on another tab.
    expect(workspace).toContain("scenarioTitleForRisk");
    expect(workspace).toContain('setTab("scenarios")');
    expect(workspace).toContain("model-name-link");
  });
});

describe("Workspace libraries catalog", () => {
  it("shows catalog evidence requirements before adding a control", () => {
    expect(workspace).toContain("Control catalog");
    expect(workspace).toContain("Evidence required");
    expect(workspace).toContain("createThreat");
  });
});

describe("Workspace control implementations", () => {
  it("patches documented statuses and links additional threats", () => {
    expect(workspace).toContain("CONTROL_STATUSES");
    expect(workspace).toContain("patchControl");
    expect(workspace).toContain("Save control");
    expect(workspace).toContain("linkControlThreat");
    expect(workspace).toContain("Link threat");
    expect(workspace).toContain("Implementation guidance");
    expect(workspace).toContain("Verification procedure");
    expect(workspace).toContain("Evidence required");
    expect(workspace).toContain("controlVerifications");
    expect(workspace).toContain("Verification history");
  });
});

describe("Workspace architecture export", () => {
  it("offers markdown and html wrappers that re-import", () => {
    expect(workspace).toContain("Export architecture as Markdown");
    expect(workspace).toContain("Export architecture as HTML");
    expect(workspace).toContain('exportModel.mutate("markdown")');
    expect(workspace).toContain('exportModel.mutate("html")');
  });
});

describe("Workspace candidate explanation", () => {
  it("cites recorded condition values and linked inventory", () => {
    expect(workspace).toContain("explainCandidate");
    expect(workspace).toContain("{row.expr} → {row.actual}");
    expect(workspace).toContain("parsed.citations");
    expect(workspace).toContain("recommendationLines");
    expect(workspace).toContain("CandidateRecommendations");
    expect(workspace).toContain("originForThreat");
    expect(workspace).toContain("The originating candidate is no longer on this model.");
    expect(workspace).toContain("Created from library");
  });
});

describe("Workspace revision compare", () => {
  it("opens materialized controls, findings, and remediation from the diff", () => {
    expect(workspace).toContain('section("Controls"');
    expect(workspace).toContain('openDomain("controls"');
    expect(workspace).toContain('section("Findings"');
    expect(workspace).toContain('section("Remediation"');
    expect(workspace).toContain('section("Assets"');
    expect(workspace).toContain('section("Data"');
    expect(workspace).toContain('section("Comments"');
    expect(workspace).toContain('section("References"');
    expect(workspace).toContain('section("Rule exceptions"');
    expect(workspace).toContain('section("Treatments"');
    expect(workspace).toContain('section("Verifications"');
    expect(workspace).toContain('section("Evidence"');
    expect(workspace).toContain('openDomain("assets"');
  });
});

describe("Workspace scenarios", () => {
  it("adds another scenario on an existing threat", () => {
    expect(workspace).toContain("createScenario");
    expect(workspace).toContain("Add scenario");
    expect(workspace).toContain("Scenario threat");
  });
});

describe("Workspace rule exceptions", () => {
  it("records a model rule exception from Review", () => {
    expect(workspace).toContain("createRuleException");
    expect(workspace).toContain("Record exception");
    expect(workspace).toContain("Rule exception id");
    expect(workspace).toContain("Remove exception");
  });

  it("edits an exception in place and accepts a date-only expiry", () => {
    expect(workspace).toContain("updateRuleException");
    expect(workspace).toContain("Edit exception");
    expect(workspace).toContain("Save exception");
    expect(workspace).toContain("YYYY-MM-DD, RFC3339, or blank (never expires)");
    expect(workspace).toContain("no longer skips the rule");
  });
});

describe("Workspace risk lifecycle", () => {
  it("records reject and advances documented risk statuses", () => {
    expect(workspace).toContain("RISK_STATUSES");
    expect(workspace).toContain("RISK_TREAT_STRATEGIES");
    expect(workspace).toContain("patchRiskStatus");
    expect(workspace).toContain("Save risk status");
    expect(workspace).toContain("riskTreatments");
    expect(workspace).toContain("Record risk");
    expect(workspace).toContain("createRisk");
    expect(workspace).toContain("scenarioTitleForRisk");
  });
});
