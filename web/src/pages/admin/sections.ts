/**
 * Administration is one page per section under `/admin/:section`.
 *
 * The registry is the single source of truth: the section strip, the route
 * redirect for an unknown section, and the body switch all read it, so a new
 * section cannot be reachable in one place and missing in another.
 *
 * A blurb is one orientation sentence. It replaces the old page-wide kicker,
 * which tried to speak for every panel at once.
 */
export const ADMIN_SECTIONS = [
  {
    id: "organization",
    label: "Organization",
    blurb: "The tenant every record in this workspace belongs to.",
  },
  {
    id: "users",
    label: "Users",
    blurb: "Who can sign in, and with what organization role.",
  },
  {
    id: "teams",
    label: "Teams",
    blurb: "Groupings for ownership and reporting.",
  },
  {
    id: "access",
    label: "Access",
    blurb: "What a caller may do, and how machines authenticate.",
  },
  {
    id: "catalogs",
    label: "Catalogs",
    blurb: "Published catalog versions this instance serves, and the plugins it runs.",
  },
  {
    id: "libraries",
    label: "Libraries",
    blurb: "Organization reference data used by rules and by review.",
  },
  {
    id: "risk-models",
    label: "Risk models",
    blurb: "How this organization scores DREAD: the factor set and the low–critical ladder.",
  },
  {
    id: "rules",
    label: "Rules",
    blurb: "Draft, publish, and simulate organization rule versions.",
  },
  {
    id: "reports",
    label: "Reports",
    blurb: "Override the built-in report templates.",
  },
  {
    id: "attack",
    label: "ATT&CK",
    blurb: "The MITRE ATT&CK Enterprise catalog this instance uses.",
  },
  {
    id: "integrations",
    label: "Integrations",
    blurb: "Jira and GitLab connectors, with dry-run, live create, and update.",
  },
  {
    id: "retention",
    label: "Retention",
    blurb: "How long routine records are kept, and immediate purge.",
  },
  {
    id: "audit",
    label: "Audit",
    blurb: "Organization-wide security events.",
  },
] as const;

export type AdminSection = (typeof ADMIN_SECTIONS)[number]["id"];

export const DEFAULT_ADMIN_SECTION: AdminSection = ADMIN_SECTIONS[0].id;
