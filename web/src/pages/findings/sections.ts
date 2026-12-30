/**
 * The Findings Center is one page per queue under `/findings/:section`.
 *
 * The four ids are the same vocabulary the organization work hints already used as
 * anchors (`/findings#candidates`), so a hint now points at a real route. The
 * registry is the single source of truth for the strip, the redirect for an
 * unknown section, and the body switch.
 *
 * Each blurb is the queue's own orientation sentence, which used to sit under a
 * panel heading; the page heading now carries it.
 */
export const FINDING_SECTIONS = [
  {
    id: "candidates",
    label: "Candidates",
    blurb: "Pending rule hits waiting for a human decision on the model.",
  },
  {
    id: "controls",
    label: "Controls",
    blurb: "Implementations that are not yet verified or marked not applicable.",
  },
  {
    id: "risks",
    label: "Risks",
    blurb: "Risks still awaiting closure (including treatment planned), newest first.",
  },
  {
    id: "findings",
    label: "Findings",
    blurb: "Accepted threats and imported SARIF results, defaulting to unfinished (open and in progress).",
  },
  {
    id: "remediation",
    label: "Remediation",
    blurb: "Unfinished tasks (open and in progress) across all models.",
  },
] as const;

export type FindingSection = (typeof FINDING_SECTIONS)[number]["id"];

export const DEFAULT_FINDING_SECTION: FindingSection = FINDING_SECTIONS[0].id;
