import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const findings = readFileSync(join(dir, "FindingsCenterPage.tsx"), "utf8");
const projects = readFileSync(join(dir, "ProjectsPage.tsx"), "utf8");
const workspace = readFileSync(join(dir, "WorkspacePage.tsx"), "utf8");

describe("Findings Center candidates queue", () => {
  it("lists pending candidates above findings and deep-links to Review", () => {
    expect(findings).toContain('id="candidates"');
    expect(findings).toContain('id="controls"');
    expect(findings).toContain('id="findings"');
    expect(findings).toContain('id="remediation"');
    expect(findings).toContain("No candidates waiting for review.");
    expect(findings).toContain("No controls waiting for verification.");
    expect(findings).toContain(
      "Organization queue for candidates awaiting review, controls still needing verification, findings, and open remediation.",
    );
    expect(findings).toContain("candidatesInbox");
    expect(findings).toContain("controlsInbox");
    expect(findings).toContain("candidateReviewHref");
    expect(findings).toContain("controlWorkspaceHref");
    expect(findings).toContain("remediationWorkspaceHref");
    expect(findings).toContain("findingWorkspaceHref");
    expect(findings).not.toMatch(/\b(accept|reject|suppress)\b/i);
    const candidatesBlock = findings.slice(
      findings.indexOf('id="candidates"'),
      findings.indexOf('id="findings"'),
    );
    expect(candidatesBlock).toContain("Open");
    expect(candidatesBlock).toContain("Assignee");
    expect(candidatesBlock).toContain("row.assignee");
    expect(candidatesBlock).toContain("Candidate assignee filter");
    expect(findings.indexOf('id="candidates"')).toBeLessThan(findings.indexOf('id="controls"'));
    expect(findings.indexOf('id="controls"')).toBeLessThan(findings.indexOf('id="findings"'));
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
    expect(workspace).toContain(
      "Cite notes, URLs, or uploaded files against threats, scenarios, risks, controls, findings, candidates, or remediation.",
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
    expect(workspace).toContain("aria-label=\"Select candidate\"");
    expect(workspace).toContain("Bulk accept");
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
      ".yaml,.yml,.json,.md,.markdown,.html,.htm,.pdf,text/yaml,application/json,text/markdown,text/html,application/pdf",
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

describe("Workspace ATT&CK matrix", () => {
  it("exports Navigator coverage from the overflow tab", () => {
    expect(workspace).toContain('id="attack-matrix"');
    expect(workspace).toContain("attackCoverage");
    expect(workspace).toContain("Export Navigator");
    expect(workspace).toContain('id: "attack"');
  });
});

describe("Workspace libraries catalog", () => {
  it("shows catalog evidence requirements before adding a control", () => {
    expect(workspace).toContain("Control catalog");
    expect(workspace).toContain("Evidence required");
    expect(workspace).toContain("createThreatFromLibrary");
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
