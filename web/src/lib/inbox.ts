export function candidateReviewHref(modelId: string, candidateId: string): string {
  const params = new URLSearchParams({ tab: "candidates", selected: candidateId });
  return `/models/${modelId}?${params.toString()}`;
}

export function controlWorkspaceHref(modelId: string, implementationId: string): string {
  const params = new URLSearchParams({ tab: "controls", selected: implementationId });
  return `/models/${modelId}?${params.toString()}`;
}

export function remediationWorkspaceHref(modelId: string, taskId: string): string {
  const params = new URLSearchParams({ tab: "remediation", selected: taskId });
  return `/models/${modelId}?${params.toString()}`;
}

export function findingWorkspaceHref(modelId: string, findingId: string): string {
  const params = new URLSearchParams({ tab: "findings", selected: findingId });
  return `/models/${modelId}?${params.toString()}`;
}

export function riskWorkspaceHref(modelId: string, riskId: string): string {
  const params = new URLSearchParams({ tab: "risks", selected: riskId });
  return `/models/${modelId}?${params.toString()}`;
}

export function selectedQueryValue(raw: string | null | undefined): string | null {
  const value = (raw ?? "").trim();
  return value.length === 0 ? null : value;
}

export type InboxWorkHint = {
  kind: "candidates" | "findings" | "controls" | "risks" | "remediation";
  text: string;
  href?: string;
};

export function inboxWorkHint(
  d:
    | {
        open_candidates: number;
        open_findings: number;
        open_controls: number;
        open_risks: number;
        open_remediation: number;
      }
    | null
    | undefined,
): InboxWorkHint | null {
  if (!d) return null;
  if (d.open_candidates > 0) {
    return {
      kind: "candidates",
      href: "/findings/candidates",
      text: `${d.open_candidates} candidates still need a human decision.`,
    };
  }
  if (d.open_findings > 0) {
    return {
      kind: "findings",
      href: "/findings/findings",
      text: `${d.open_findings} findings are still unfinished.`,
    };
  }
  if (d.open_controls > 0) {
    return {
      kind: "controls",
      href: "/findings/controls",
      text: `${d.open_controls} controls still need verification.`,
    };
  }
  if (d.open_risks > 0) {
    return {
      kind: "risks",
      href: "/findings/risks",
      text: `${d.open_risks} risks still need closure.`,
    };
  }
  if (d.open_remediation > 0) {
    return {
      kind: "remediation",
      href: "/findings/remediation",
      text: `${d.open_remediation} remediation tasks are still unfinished.`,
    };
  }
  return null;
}
