export type AuthUser = {
  id: string;
  organization_id: string;
  email: string;
  display_name: string;
  role: string;
  permissions: string[];
  email_verified: boolean;
};

export type SessionIssued = { token: string; user: AuthUser };

/**
 * Returned instead of a session when the account has a confirmed second factor. The shape is
 * distinct so existing callers that read `token` keep working unchanged.
 */
export type MfaRequired = {
  mfa_required: true;
  challenge: string;
  expires_at: string;
};

export type LoginOutcome = SessionIssued | MfaRequired;

export function isMfaRequired(value: LoginOutcome): value is MfaRequired {
  return (value as MfaRequired).mfa_required === true;
}

/** Read-only projection: what each risk claims to do, and whether a control sits behind it. */
export type RiskTreatmentCoverage = {
  risk_id: string;
  title: string;
  status: string;
  final_score: number;
  threat_id: string | null;
  strategy: string | null;
  mitigating_controls: number;
  verified_controls: number;
  unsupported_mitigation: boolean;
};

/**
 * A risk row. `level` is the band its `final_score` reads as under the active risk model, which
 * the server computes so a configured ladder is labeled correctly.
 *
 * Three scoring methods coexist: DREAD (five factors, each 1..10, summed), CVSS v3.1 (the eight
 * base metrics, 0.0–10.0), and Likelihood × Impact (the product of two axes). `scoring_method` and
 * `breakdown` say which one produced this row, and the breakdown is the audit history behind the
 * total.
 */
export type RiskFactor = { factor: string; value: number };

export type RiskMethod = "dread" | "cvss_31" | "matrix";

export type DreadBreakdown = { method: "dread"; factors: RiskFactor[] };
export type MatrixBreakdown = { method: "matrix"; likelihood: number; impact: number };
export type CvssBreakdown = { method: "cvss_31" } & Record<string, string>;
export type RiskBreakdown = DreadBreakdown | MatrixBreakdown | CvssBreakdown;

export type RiskRow = {
  id: string;
  title: string;
  status: string;
  scoring_method: RiskMethod;
  calculated_score: number;
  final_score: number;
  override_score?: number | null;
  level: string;
  breakdown: RiskBreakdown;
  threat_id: string | null;
  scenario_id?: string | null;
  [key: string]: unknown;
};

/** The five DREAD factors, in the order the platform presents them. */
export const DREAD_FACTORS = [
  "damage",
  "reproducibility",
  "exploitability",
  "affected_users",
  "discoverability",
] as const;

/**
 * The eight CVSS v3.1 base metrics, in specification order: [stored key, vector abbreviation,
 * accepted values]. The order is what makes an assembled vector string valid.
 */
export const CVSS31_METRICS: Array<readonly [string, string, readonly string[]]> = [
  ["attack_vector", "AV", ["network", "adjacent", "local", "physical"]],
  ["attack_complexity", "AC", ["low", "high"]],
  ["privileges_required", "PR", ["none", "low", "high"]],
  ["user_interaction", "UI", ["none", "required"]],
  ["scope", "S", ["unchanged", "changed"]],
  ["confidentiality", "C", ["none", "low", "high"]],
  ["integrity", "I", ["none", "low", "high"]],
  ["availability", "A", ["none", "low", "high"]],
] as const;

/** The score ladder an organization's active risk model carries. */
export type RiskBand = { max: number; level: string };

/** The active risk model's method, factors, and ladder. */
export type RiskModelShape = {
  method: RiskMethod;
  factors: string[];
  likelihood: number[];
  impact: number[];
  bands: RiskBand[];
  label: string;
};

/** One reason the release gate refuses a model, with a stable code and the offending record. */
export type GateBlocker = {
  code: string;
  subject_id: string;
  detail: string;
};

/** The answer to "may this release ship?" for one model. */
export type GateDecision = {
  allowed: boolean;
  posture: string;
  open_high_risks: number;
  open_high_findings: number;
  blockers: GateBlocker[];
};

/** One reason to model again, with the record that changed. */
export type RemodelSignal = {
  kind: string;
  detail: string;
  subject_id: string;
};

export type RemodelSignals = {
  analyzed_revision: string | null;
  current_revision: string | null;
  signals: RemodelSignal[];
};

/** A testable security requirement, cited by its per-model `SR-###` code. */
export type SecurityRequirementRow = {
  id: string;
  code: string;
  title: string;
  statement: string;
  rationale: string | null;
  status: string;
  priority: string;
  threat_id: string | null;
  control_implementation_id: string | null;
  element_ids_json: string;
  verification_method: string | null;
  verification_procedure: string | null;
  verified_by: string | null;
  verified_at: string | null;
};

export type PatchSecurityRequirementBody = {
  title?: string;
  statement?: string;
  rationale?: string;
  status?: string;
  priority?: string;
  threat_id?: string;
  control_implementation_id?: string;
  element_ids?: string[];
  verification_method?: string;
  verification_procedure?: string;
};

export type VerifySecurityRequirementBody = {
  result: string;
  method?: string;
  procedure?: string;
  notes?: string;
};

/** The `Threat -> Requirement -> Control -> Verification` chain, derived on read. */
export type RequirementCoverage = {
  requirements: Array<{
    requirement_id: string;
    code: string;
    title: string;
    status: string;
    threat_id: string | null;
    control_implementation_id: string | null;
    has_control: boolean;
    control_status: string | null;
    verified_controls: number;
    evidence_count: number;
    unsatisfied: boolean;
  }>;
  summary: {
    requirements: number;
    unsatisfied: number;
    verified: number;
    without_control: number;
    without_threat: number;
  };
};

export type TreatmentCoverage = {
  risks: RiskTreatmentCoverage[];
  summary: {
    risks: number;
    untreated: number;
    unsupported_mitigation: number;
    with_verified_control: number;
  };
};

export type MfaStatus = {
  available: boolean;
  enabled: boolean;
  confirmed_at: string | null;
  recovery_codes_remaining: number;
};

export type MfaEnrollment = {
  secret: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
};

export type MfaConfirmation = {
  confirmed_at: string;
  recovery_codes: string[];
};

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function token(): string | null {
  return localStorage.getItem("tf_token");
}

export function setToken(value: string | null) {
  if (value) localStorage.setItem("tf_token", value);
  else localStorage.removeItem("tf_token");
}

export function hasToken() {
  return Boolean(token());
}

/**
 * Subscribe to model collaboration SSE. Uses the same Bearer/cookie auth as `api`.
 * Calls `onEvent` for each presence event belonging to this model.
 */
export async function subscribeCollabEvents(
  modelId: string,
  onEvent: (event: PresenceEvent) => void,
  signal: AbortSignal,
): Promise<void> {
  const headers = new Headers();
  const t = token();
  if (t) headers.set("authorization", `Bearer ${t}`);
  const res = await fetch(`/api/v1/threat-models/${modelId}/collab/events`, {
    headers,
    credentials: "include",
    signal,
  });
  if (!res.ok || !res.body) {
    throw new ApiError(res.status, "ERROR", res.statusText || "collab events failed");
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const chunks = buffer.split("\n\n");
    buffer = chunks.pop() ?? "";
    for (const chunk of chunks) {
      const dataLine = chunk
        .split("\n")
        .map((line) => line.trimEnd())
        .find((line) => line.startsWith("data:"));
      if (!dataLine) continue;
      const raw = dataLine.slice(5).trim();
      if (!raw || raw === "{}") continue;
      try {
        onEvent(JSON.parse(raw) as PresenceEvent);
      } catch {
        /* ignore malformed frames */
      }
    }
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof FormData) && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  const t = token();
  if (t) headers.set("authorization", `Bearer ${t}`);
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: { error?: { code?: string; message?: string } } = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      const looksHtml = /^\s*</.test(text);
      throw new ApiError(
        res.status,
        "BAD_RESPONSE",
        looksHtml
          ? "API returned HTML instead of JSON — is the backend running the latest build?"
          : `Invalid JSON response (${res.status})`,
      );
    }
  }
  if (!res.ok) {
    throw new ApiError(
      res.status,
      data?.error?.code ?? "ERROR",
      data?.error?.message ?? res.statusText,
    );
  }
  return data as T;
}

/** Download an endpoint that returns a file with a Content-Disposition filename. */
export async function apiDownload(
  path: string,
  fallbackFilename: string,
): Promise<{ blob: Blob; filename: string }> {
  const headers = new Headers();
  const t = token();
  if (t) headers.set("authorization", `Bearer ${t}`);
  const res = await fetch(`/api/v1${path}`, { headers, credentials: "include" });
  if (!res.ok) {
    const text = await res.text();
    let message = res.statusText;
    try {
      message = JSON.parse(text)?.error?.message ?? message;
    } catch {
      /* keep the status text */
    }
    throw new ApiError(res.status, "ERROR", message);
  }
  const disposition = res.headers.get("content-disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(disposition);
  return { blob: await res.blob(), filename: match?.[1] ?? fallbackFilename };
}

/** Fetch endpoints that return YAML/plain text instead of JSON. */
export async function apiText(path: string, init: RequestInit = {}): Promise<string> {
  const headers = new Headers(init.headers);
  const t = token();
  if (t) headers.set("authorization", `Bearer ${t}`);
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  const text = await res.text();
  if (!res.ok) {
    let message = res.statusText;
    try {
      const data = JSON.parse(text);
      message = data?.error?.message ?? message;
    } catch {
      /* keep statusText */
    }
    throw new ApiError(res.status, "ERROR", message);
  }
  return text;
}

export const client = {
  setupStatus: () => api<{ complete: boolean }>("/setup/status"),
  setup: (body: object) => api<{ token: string; user: AuthUser }>("/setup", { method: "POST", body: JSON.stringify(body) }),
  login: (body: object) => api<LoginOutcome>("/auth/login", { method: "POST", body: JSON.stringify(body) }),
  verifyMfa: (body: { challenge: string; code: string }) =>
    api<SessionIssued>("/auth/mfa/verify", { method: "POST", body: JSON.stringify(body) }),
  mfaStatus: () => api<MfaStatus>("/auth/mfa"),
  mfaEnroll: () => api<MfaEnrollment>("/auth/mfa/enroll", { method: "POST" }),
  mfaConfirm: (body: { code: string }) =>
    api<MfaConfirmation>("/auth/mfa/confirm", { method: "POST", body: JSON.stringify(body) }),
  mfaDisable: (body: { password: string; code: string }) =>
    api<void>("/auth/mfa/disable", { method: "POST", body: JSON.stringify(body) }),
  logout: () => api<void>("/auth/logout", { method: "POST" }),
  logoutAll: () => api<void>("/auth/logout-all", { method: "POST" }),
  me: () => api<AuthUser>("/auth/me"),
  changePassword: (body: { current_password: string; new_password: string }) =>
    api<void>("/auth/change-password", { method: "POST", body: JSON.stringify(body) }),
  requestPasswordReset: (email: string) =>
    api<{ ok: boolean; token?: string; expires_at?: string }>("/auth/password-reset/request", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  confirmPasswordReset: (body: { token: string; new_password: string }) =>
    api<void>("/auth/password-reset/confirm", { method: "POST", body: JSON.stringify(body) }),
  requestEmailVerification: () =>
    api<{ token: string; expires_at: string }>("/auth/email-verification/request", {
      method: "POST",
    }),
  confirmEmailVerification: (token: string) =>
    api<void>("/auth/email-verification/confirm", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  projects: () => api<Array<Record<string, unknown>>>("/projects"),
  createProject: (body: object) => api<Record<string, string>>("/projects", { method: "POST", body: JSON.stringify(body) }),
  patchProject: (id: string, body: { name?: string; description?: string }) =>
    api<Record<string, unknown>>(`/projects/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteProject: (id: string) => api<void>(`/projects/${id}`, { method: "DELETE" }),
  models: (projectId: string) => api<Array<Record<string, unknown>>>(`/projects/${projectId}/threat-models`),
  createModel: (projectId: string, body: object) =>
    api<Record<string, string>>(`/projects/${projectId}/threat-models`, { method: "POST", body: JSON.stringify(body) }),
  model: (id: string) => api<Record<string, unknown>>(`/threat-models/${id}`),
  putAnalysisPolicy: (
    id: string,
    body: { on_save: boolean; on_publish: boolean; schedule_hours: number | null },
  ) =>
    api<{ on_save: boolean; on_publish: boolean; schedule_hours: number | null }>(
      `/threat-models/${id}/analysis-policy`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  architecture: (id: string) => api<Architecture>(`/threat-models/${id}/architecture`),
  saveArchitecture: (id: string, body: ArchitectureWrite) =>
    api<Architecture>(`/threat-models/${id}/architecture`, { method: "PUT", body: JSON.stringify(body) }),
  patchModel: (id: string, body: object) =>
    api<Record<string, unknown>>(`/threat-models/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteModel: (id: string) => api<void>(`/threat-models/${id}`, { method: "DELETE" }),
  validate: (id: string) => api<{ issues: Issue[] }>(`/threat-models/${id}/validate`, { method: "POST", body: "{}" }),
  /** Enqueues analysis without blocking; use `waitForAnalysis` for completion. */
  analyze: (id: string) =>
    api<AnalysisRun>(`/threat-models/${id}/analyze?wait=false`, { method: "POST", body: "{}" }),
  job: (id: string) => api<JobRecord>(`/jobs/${id}`),
  /**
   * Wait for an analysis run via SSE, with job polling as fallback when events are missed.
   */
  waitForAnalysis: async (run: AnalysisRun, opts?: { timeoutMs?: number; pollMs?: number }) => {
    const timeoutMs = opts?.timeoutMs ?? 60_000;
    const pollMs = opts?.pollMs ?? 500;
    const jobId = typeof run.job_id === "string" ? run.job_id : null;
    if (!jobId) {
      throw new ApiError(500, "ERROR", "Analysis run has no job_id");
    }
    const terminal = new Set(["succeeded", "failed", "canceled"]);
    return await new Promise<JobRecord>((resolve, reject) => {
      let settled = false;
      let es: EventSource | null = null;
      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        window.clearInterval(pollTimer);
        window.clearTimeout(timeoutTimer);
        es?.close();
        fn();
      };
      const applyJob = (job: JobRecord) => {
        if (!terminal.has(job.status)) return;
        if (job.status === "succeeded") {
          finish(() => resolve(job));
        } else {
          finish(() =>
            reject(new ApiError(500, "JOB_FAILED", job.error ?? `Analysis ${job.status}`)),
          );
        }
      };
      try {
        es = new EventSource(`/api/v1/analysis-runs/${encodeURIComponent(run.id)}/events`, {
          withCredentials: true,
        });
        es.onmessage = (ev) => {
          try {
            const data = JSON.parse(ev.data) as { status?: string; message?: string };
            if (!data.status || !terminal.has(data.status)) return;
            if (data.status === "succeeded") {
              finish(() => resolve({ id: jobId, status: "succeeded", progress: 100, error: null }));
            } else {
              finish(() =>
                reject(new ApiError(500, "JOB_FAILED", data.message ?? `Analysis ${data.status}`)),
              );
            }
          } catch {
            /* ignore malformed SSE payloads */
          }
        };
        es.onerror = () => {
          /* keep polling; EventSource will retry until we close it */
        };
      } catch {
        es = null;
      }
      const pollTimer = window.setInterval(() => {
        void api<JobRecord>(`/jobs/${jobId}`).then(applyJob).catch(() => undefined);
      }, pollMs);
      const timeoutTimer = window.setTimeout(() => {
        finish(() => reject(new ApiError(504, "TIMEOUT", "Analysis wait timed out")));
      }, timeoutMs);
      void api<JobRecord>(`/jobs/${jobId}`).then(applyJob).catch(() => undefined);
    });
  },
  candidates: (id: string) => api<Candidate[]>(`/threat-models/${id}/candidates`),
  threats: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/threats`),
  // One endpoint covers both origins: `library_id` instantiates a library item, omitting it records
  // a threat the analyst identified (`title` then required).
  createThreat: (
    modelId: string,
    body: {
      library_id?: string;
      affected_element_ids?: string[];
      title?: string;
      description?: string;
      severity?: string;
      stride?: string;
      confidence?: number;
      taxonomy?: Array<{ scheme: string; key: string }>;
    },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/threats`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchThreat: (
    id: string,
    body: {
      status?: string;
      taxonomy?: Array<{ scheme: string; key: string }>;
      affected_element_ids?: string[];
    },
  ) => api<Record<string, unknown>>(`/threats/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  scenarios: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/scenarios`),
  createScenario: (
    modelId: string,
    body: { threat_id: string; title: string; description?: string; actor?: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/scenarios`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchScenario: (
    id: string,
    body: { title?: string; description?: string; actor?: string },
  ) =>
    api<Record<string, unknown>>(`/scenarios/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  risks: (id: string) => api<RiskRow[]>(`/threat-models/${id}/risks`),
  releaseGate: (id: string) => api<GateDecision>(`/threat-models/${id}/release-gate`),
  /** Why the model may need modelling again: changes since the revision the analysis read. */
  remodelSignals: (id: string) => api<RemodelSignals>(`/threat-models/${id}/remodel-signals`),
  securityRequirements: (id: string) =>
    api<SecurityRequirementRow[]>(`/threat-models/${id}/security-requirements`),
  createSecurityRequirement: (
    modelId: string,
    body: {
      title: string;
      statement: string;
      rationale?: string;
      priority?: string;
      threat_id?: string;
      control_implementation_id?: string;
      element_ids?: string[];
    },
  ) =>
    api<SecurityRequirementRow>(`/threat-models/${modelId}/security-requirements`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchSecurityRequirement: (id: string, body: PatchSecurityRequirementBody) =>
    api<SecurityRequirementRow>(`/security-requirements/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteSecurityRequirement: (id: string) =>
    api<void>(`/security-requirements/${id}`, { method: "DELETE" }),
  verifySecurityRequirement: (id: string, body: VerifySecurityRequirementBody) =>
    api<SecurityRequirementRow>(`/security-requirements/${id}/verify`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  requirementCoverage: (id: string) =>
    api<RequirementCoverage>(`/threat-models/${id}/requirements-coverage`),
  // Derived through the parent threat: a treatment records a strategy, and controls link to a
  // threat, so nothing joins them directly.
  treatmentCoverage: (id: string) =>
    api<TreatmentCoverage>(`/threat-models/${id}/treatment-coverage`),
  createRisk: (
    modelId: string,
    body: {
      title: string;
      breakdown: RiskBreakdown;
      threat_id?: string;
      scenario_id?: string;
    },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/risks`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  controls: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/controls`),
  createControl: (
    modelId: string,
    body: { control_id: string; threat_id?: string; notes?: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/controls`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  findings: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/findings`),
  importSarif: (id: string, content: string) =>
    api<{ imported: number; skipped: number; unmatched: number; findings: Array<Record<string, unknown>> }>(
      `/threat-models/${id}/findings/import`,
      { method: "POST", body: JSON.stringify({ content }) },
    ),
  exportFindingsSarif: (id: string) =>
    apiDownload(`/threat-models/${id}/findings/export`, "findings.sarif"),
  candidatesInbox: (assignee?: string) => {
    const trimmed = assignee?.trim();
    const query = trimmed ? `?assignee=${encodeURIComponent(trimmed)}` : "";
    return api<Array<Record<string, unknown>>>(`/candidates${query}`);
  },
  controlsInbox: () => api<Array<Record<string, unknown>>>("/controls"),
  risksInbox: () => api<Array<Record<string, unknown>>>("/risks"),
  findingsInbox: () => api<Array<Record<string, unknown>>>("/findings"),
  remediationInbox: () => api<Array<Record<string, unknown>>>("/remediation"),
  patchFinding: (id: string, body: { status: string }) =>
    api<Record<string, unknown>>(`/findings/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  evidence: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/evidence`),
  references: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/references`),
  createReference: (
    modelId: string,
    body: { related_type: string; related_id: string; title: string; url: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/references`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteReference: (id: string) => api<void>(`/references/${id}`, { method: "DELETE" }),  assets: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/assets`),
  createAsset: (
    modelId: string,
    body: {
      name: string;
      description?: string;
      classification?: string;
      asset_class?: string;
      confidentiality?: string;
      integrity?: string;
      availability?: string;
    },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/assets`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteAsset: (id: string) => api<void>(`/assets/${id}`, { method: "DELETE" }),
  patchAsset: (
    id: string,
    body: {
      description?: string;
      classification?: string;
      asset_class?: string;
      confidentiality?: string;
      integrity?: string;
      availability?: string;
      element_ids?: string[];
    },
  ) => api<Record<string, unknown>>(`/assets/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  dataObjects: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/data-objects`),
  createDataObject: (
    modelId: string,
    body: {
      name: string;
      classification?: string;
      sensitivity?: string;
      asset_class?: string;
      confidentiality?: string;
      integrity?: string;
      availability?: string;
    },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/data-objects`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteDataObject: (id: string) => api<void>(`/data-objects/${id}`, { method: "DELETE" }),
  patchDataObject: (
    id: string,
    body: {
      classification?: string;
      sensitivity?: string;
      asset_class?: string;
      confidentiality?: string;
      integrity?: string;
      availability?: string;
      element_ids?: string[];
    },
  ) =>
    api<Record<string, unknown>>(`/data-objects/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  createEvidence: (
    modelId: string,
    body: {
      kind: string;
      title: string;
      body?: string;
      url?: string;
      storage_ref?: string;
      related_type?: string;
      related_id?: string;
    },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/evidence`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  uploadEvidence: (
    modelId: string,
    body: {
      file: File;
      title?: string;
      related_type?: string;
      related_id?: string;
    },
  ) => {
    const form = new FormData();
    form.append("file", body.file);
    if (body.title?.trim()) form.append("title", body.title.trim());
    if (body.related_type) form.append("related_type", body.related_type);
    if (body.related_id) form.append("related_id", body.related_id);
    return api<Record<string, unknown>>(`/threat-models/${modelId}/evidence/upload`, {
      method: "POST",
      body: form,
    });
  },
  downloadEvidenceContent: async (id: string) => {
    const headers = new Headers();
    const t = token();
    if (t) headers.set("authorization", `Bearer ${t}`);
    const res = await fetch(`/api/v1/evidence/${id}/content`, {
      headers,
      credentials: "include",
    });
    if (!res.ok) {
      const text = await res.text();
      let message = res.statusText;
      try {
        message = JSON.parse(text)?.error?.message ?? message;
      } catch {
        /* keep */
      }
      throw new ApiError(res.status, "ERROR", message);
    }
    const blob = await res.blob();
    const disposition = res.headers.get("content-disposition") ?? "";
    const match = /filename="([^"]+)"/.exec(disposition);
    return { blob, filename: match?.[1] ?? "attachment.bin" };
  },
  accept: (id: string) => api<Candidate>(`/candidates/${id}/accept`, { method: "POST", body: "{}" }),
  reject: (id: string, reason: string) =>
    api<Candidate>(`/candidates/${id}/reject`, { method: "POST", body: JSON.stringify({ reason }) }),
  suppress: (id: string, reason: string, expires_at?: string) =>
    api<Candidate>(`/candidates/${id}/suppress`, {
      method: "POST",
      body: JSON.stringify({ reason, expires_at: expires_at || undefined }),
    }),
  patchCandidate: (id: string, body: { severity?: string; assignee?: string | null }) =>
    api<Candidate>(`/candidates/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  bulkReview: (
    action: "accept" | "reject" | "suppress",
    ids: string[],
    reason?: string,
    expires_at?: string,
  ) =>
    api<{ updated: Candidate[] }>("/candidates/bulk", {
      method: "POST",
      body: JSON.stringify({ action, ids, reason, expires_at: expires_at || undefined }),
    }),
  overrideRisk: (id: string, body: { breakdown: RiskBreakdown; reason: string }) =>
    api<Record<string, unknown>>(`/risks/${id}/override`, { method: "POST", body: JSON.stringify(body) }),
  /** Scores a risk again, which is how it moves onto another method after a model change. */
  rescoreRisk: (
    id: string,
    body: { breakdown: RiskBreakdown; risk_model_id?: string; keep_override?: boolean },
  ) =>
    api<Record<string, unknown>>(`/risks/${id}/rescore`, { method: "POST", body: JSON.stringify(body) }),
  /** What the active model makes of a breakdown, without recording a risk. */
  riskScorePreview: (modelId: string, body: { breakdown: RiskBreakdown }) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/risk-score-preview`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  treatRisk: (
    id: string,
    body: { strategy: string; notes?: string; accept_expires_at?: string },
  ) =>
    api<Record<string, unknown>>(`/risks/${id}/treat`, { method: "POST", body: JSON.stringify(body) }),
  patchRiskStatus: (
    id: string,
    body: { status: string; notes?: string; accept_expires_at?: string },
  ) =>
    api<Record<string, unknown>>(`/risks/${id}/status`, { method: "PATCH", body: JSON.stringify(body) }),
  riskTreatments: (id: string) => api<Array<Record<string, unknown>>>(`/risks/${id}/treatments`),
  controlVerifications: (id: string) =>
    api<Array<Record<string, unknown>>>(`/controls/${id}/verifications`),
  verifyControl: (id: string, body: { result: string; notes?: string }) =>
    api<Record<string, unknown>>(`/controls/${id}/verify`, { method: "POST", body: JSON.stringify(body) }),
  patchControl: (id: string, body: { status?: string; owner?: string; notes?: string }) =>
    api<Record<string, unknown>>(`/controls/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  controlThreats: (id: string) => api<Array<Record<string, unknown>>>(`/controls/${id}/threats`),
  linkControlThreat: (id: string, threatId: string) =>
    api<Array<Record<string, unknown>>>(`/controls/${id}/threats`, {
      method: "POST",
      body: JSON.stringify({ threat_id: threatId }),
    }),
  report: (modelId: string, kind: string, format: "markdown" | "html" = "markdown") =>
    api<Record<string, string>>(`/threat-models/${modelId}/reports`, {
      method: "POST",
      body: JSON.stringify({ kind, format }),
    }),
  storedReport: (id: string) => api<Record<string, string>>(`/reports/${id}`),
  reportPdf: (id: string) => apiDownload(`/reports/${id}/pdf`, "report.pdf"),
  reportTemplates: () => api<Array<Record<string, unknown>>>("/report-templates"),
  upsertReportTemplate: (
    kind: string,
    format: string,
    body: { name?: string; body: string },
  ) =>
    api<Record<string, unknown>>(`/report-templates/${encodeURIComponent(kind)}/${encodeURIComponent(format)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  deleteReportTemplate: (kind: string, format: string) =>
    api<void>(
      `/report-templates/${encodeURIComponent(kind)}/${encodeURIComponent(format)}`,
      { method: "DELETE" },
    ),
  retentionPolicy: () => api<Record<string, unknown>>("/retention-policy"),
  updateRetentionPolicy: (body: {
    audit_routine_days?: number;
    reports_days?: number;
    jobs_days?: number;
    analysis_runs_days?: number;
  }) =>
    api<Record<string, unknown>>("/retention-policy", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  purgeRetention: () =>
    api<Record<string, unknown>>("/retention-policy/purge", { method: "POST" }),
  importModel: (id: string, content: string) =>
    api<ImportDraft>(`/threat-models/${id}/import`, { method: "POST", body: JSON.stringify({ content }) }),
  // A model with nothing staged answers with a null body, so this is a normal
  // result rather than an error the caller has to catch.
  importDraft: (id: string) => api<ImportDraft | null>(`/threat-models/${id}/import-draft`),
  commitImportDraft: (id: string) =>
    api<Architecture>(`/threat-models/${id}/import-draft/commit`, { method: "POST" }),
  discardImportDraft: (id: string) =>
    api<void>(`/threat-models/${id}/import-draft`, { method: "DELETE" }),
  exportModel: (id: string, format: "yaml" | "json" | "markdown" | "html" = "yaml") =>
    apiText(`/threat-models/${id}/export?format=${format}`),
  downloadDiagram: async (id: string, format: "svg" | "png" = "svg") => {
    const headers = new Headers();
    const t = token();
    if (t) headers.set("authorization", `Bearer ${t}`);
    const res = await fetch(`/api/v1/threat-models/${id}/diagram?format=${format}`, {
      headers,
      credentials: "include",
    });
    if (!res.ok) {
      const text = await res.text();
      let message = res.statusText;
      try {
        message = JSON.parse(text)?.error?.message ?? message;
      } catch {
        /* keep */
      }
      throw new ApiError(res.status, "ERROR", message);
    }
    const blob = await res.blob();
    const disposition = res.headers.get("content-disposition") ?? "";
    const match = /filename="([^"]+)"/.exec(disposition);
    return { blob, filename: match?.[1] ?? `architecture.${format}` };
  },
  lock: (id: string) => api<Record<string, unknown>>(`/threat-models/${id}/lock`, { method: "POST" }),
  unlock: (id: string) => api<Record<string, unknown>>(`/threat-models/${id}/unlock`, { method: "POST" }),
  audit: (action?: string, resourceType?: string) => {
    const params = new URLSearchParams();
    const trimmedAction = action?.trim();
    if (trimmedAction) params.set("action", trimmedAction);
    const trimmedResource = resourceType?.trim();
    if (trimmedResource) params.set("resource_type", trimmedResource);
    const query = params.toString();
    return api<Array<Record<string, unknown>>>(`/audit-events${query ? `?${query}` : ""}`);
  },
  modelAudit: (modelId: string, action?: string, resourceType?: string) => {
    const params = new URLSearchParams();
    const trimmedAction = action?.trim();
    if (trimmedAction) params.set("action", trimmedAction);
    const trimmedResource = resourceType?.trim();
    if (trimmedResource) params.set("resource_type", trimmedResource);
    const query = params.toString();
    return api<Array<Record<string, unknown>>>(
      `/threat-models/${modelId}/audit${query ? `?${query}` : ""}`,
    );
  },
  comments: (modelId: string) =>
    api<Array<Record<string, unknown>>>(`/threat-models/${modelId}/comments`),
  ruleExceptions: (modelId: string) =>
    api<Array<Record<string, unknown>>>(`/threat-models/${modelId}/rule-exceptions`),
  createRuleException: (
    modelId: string,
    body: { rule_id: string; reason: string; expires_at?: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/rule-exceptions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteRuleException: (id: string) => api<void>(`/rule-exceptions/${id}`, { method: "DELETE" }),
  updateRuleException: (
    id: string,
    body: { reason?: string; expires_at?: string | null },
  ) =>
    api<Record<string, unknown>>(`/rule-exceptions/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  createComment: (
    modelId: string,
    body: { body: string; related_type?: string; related_id?: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/comments`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteComment: (id: string) => api<void>(`/comments/${id}`, { method: "DELETE" }),
  // Record lifecycle. A guarded delete answers 409 with the dependents that still reference the
  // record, so the caller can clear them first.
  deleteThreat: (id: string) => api<void>(`/threats/${id}`, { method: "DELETE" }),
  deleteScenario: (id: string) => api<void>(`/scenarios/${id}`, { method: "DELETE" }),
  deleteRisk: (id: string) => api<void>(`/risks/${id}`, { method: "DELETE" }),
  deleteControl: (id: string) => api<void>(`/controls/${id}`, { method: "DELETE" }),
  deleteFinding: (id: string) => api<void>(`/findings/${id}`, { method: "DELETE" }),
  deleteRemediation: (id: string) => api<void>(`/remediation/${id}`, { method: "DELETE" }),
  deleteEvidence: (id: string) => api<void>(`/evidence/${id}`, { method: "DELETE" }),
  activity: (modelId: string) =>
    api<Array<Record<string, unknown>>>(`/threat-models/${modelId}/activity`),
  dashboard: () =>
    api<{
      projects: number;
      models: number;
      open_candidates: number;
      open_risks: number;
      open_findings: number;
      open_controls: number;
      open_remediation: number;
    }>("/dashboard"),
  runs: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/analysis-runs`),
  analysisResults: (runId: string) =>
    api<Array<Record<string, unknown>>>(`/analysis-runs/${runId}/results`),
  revisions: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/revisions`),
  snapshots: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/snapshots`),
  createSnapshot: (id: string, name: string) =>
    api<Record<string, unknown>>(`/threat-models/${id}/snapshots`, {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  restoreSnapshot: (id: string) => api<Architecture>(`/snapshots/${id}/restore`, { method: "POST" }),
  transition: (id: string, status: string) =>
    api<Record<string, unknown>>(`/threat-models/${id}/transition`, {
      method: "POST",
      body: JSON.stringify({ status }),
    }),
  applyTemplate: (id: string, templateId: string) =>
    api<Architecture>(`/threat-models/${id}/apply-template`, {
      method: "POST",
      body: JSON.stringify({ template_id: templateId }),
    }),
  templates: () => api<Array<Record<string, unknown>>>("/templates"),
  remediation: (id: string) => api<Array<Record<string, unknown>>>(`/threat-models/${id}/remediation`),
  createRemediation: (
    modelId: string,
    body: { finding_id: string; title: string; assignee?: string; due_at?: string },
  ) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/remediation`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchRemediation: (
    id: string,
    body: { status?: string; assignee?: string; due_at?: string | null },
  ) =>
    api<Record<string, unknown>>(`/remediation/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  libraries: (projectId?: string) =>
    api<Array<Record<string, unknown>>>(
      `/libraries${projectId ? `?project_id=${encodeURIComponent(projectId)}` : ""}`,
    ),
  createLibrary: (body: {
    library_id: string;
    name: string;
    description?: string;
    severity?: string;
    stride?: string;
    taxonomy?: Array<{ scheme: string; key: string }>;
    project_id?: string;
  }) =>
    api<Record<string, unknown>>("/libraries", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  controlCatalog: () => api<Array<Record<string, unknown>>>("/control-catalog"),
  controlPacks: () => api<Array<Record<string, unknown>>>("/control-packs"),
  taxonomy: (scheme?: string) =>
    api<Array<Record<string, unknown>>>(
      `/taxonomy${scheme ? `?scheme=${encodeURIComponent(scheme)}` : ""}`,
    ),
  createTaxonomy: (body: { key: string; name: string; description?: string }) =>
    api<Record<string, unknown>>("/taxonomy", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  attackCatalog: () => api<AttackCatalogMeta>("/attack-catalog"),
  uploadAttackCatalog: (stix: unknown) =>
    api<AttackCatalogMeta>("/attack-catalog", { method: "POST", body: JSON.stringify(stix) }),
  attackCoverage: (id: string) => api<AttackCoverage>(`/threat-models/${id}/attack-coverage`),
  attackNavigator: (id: string) =>
    api<Record<string, unknown>>(`/threat-models/${id}/attack-navigator`),
  attackPaths: (id: string) => api<AttackPathReport>(`/threat-models/${id}/attack-paths`),
  createAgentSession: (id: string, body: { title?: string } = {}) =>
    api<AgentSession>(`/threat-models/${id}/agent/sessions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAgentSessions: (id: string) =>
    api<AgentSession[]>(`/threat-models/${id}/agent/sessions`),
  listAgentMessages: (id: string, sessionId: string) =>
    api<AgentMessage[]>(`/threat-models/${id}/agent/sessions/${sessionId}/messages`),
  agentMessage: (
    id: string,
    sessionId: string,
    body: { content: string; code_blob?: string },
  ) =>
    api<AgentMessage[]>(`/threat-models/${id}/agent/sessions/${sessionId}/messages`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  collabPresence: (id: string) => api<PresenceEvent[]>(`/threat-models/${id}/collab/presence`),
  heartbeatPresence: (
    id: string,
    body: { action?: string; selection?: string; display_name?: string } = {},
  ) =>
    api<PresenceEvent>(`/threat-models/${id}/collab/presence`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listConnectors: () => api<IntegrationConnector[]>("/integrations/connectors"),
  createConnector: (body: {
    kind: string;
    name: string;
    base_url: string;
    project_key?: string;
    secret_ref?: string;
    enabled?: boolean;
  }) =>
    api<IntegrationConnector>("/integrations/connectors", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  dryRunFindingIssue: (connectorId: string, findingId: string) =>
    api<IntegrationDryRun>(
      `/integrations/connectors/${connectorId}/dry-run/finding/${findingId}`,
      { method: "POST" },
    ),
  dryRunRemediationIssue: (connectorId: string, remediationId: string) =>
    api<IntegrationDryRun>(
      `/integrations/connectors/${connectorId}/dry-run/remediation/${remediationId}`,
      { method: "POST" },
    ),
  createFindingIssue: (connectorId: string, findingId: string) =>
    api<IntegrationIssueResult>(
      `/integrations/connectors/${connectorId}/issues/finding/${findingId}`,
      { method: "POST" },
    ),
  createRemediationIssue: (connectorId: string, remediationId: string) =>
    api<IntegrationIssueResult>(
      `/integrations/connectors/${connectorId}/issues/remediation/${remediationId}`,
      { method: "POST" },
    ),
  updateFindingIssue: (
    connectorId: string,
    findingId: string,
    body: { reference_id?: string } = {},
  ) =>
    api<IntegrationIssueResult>(
      `/integrations/connectors/${connectorId}/issues/finding/${findingId}`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  updateRemediationIssue: (
    connectorId: string,
    remediationId: string,
    body: { reference_id?: string } = {},
  ) =>
    api<IntegrationIssueResult>(
      `/integrations/connectors/${connectorId}/issues/remediation/${remediationId}`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  search: (q: string) =>
    api<{ query: string; hits: Array<Record<string, unknown>> }>(
      `/search?q=${encodeURIComponent(q)}`,
    ),
  tokens: () => api<Array<Record<string, unknown>>>("/api-tokens"),
  createToken: (name: string) =>
    api<{ token: string; record: Record<string, unknown> }>("/api-tokens", {
      method: "POST",
      body: JSON.stringify({ name }),
    }),
  revokeToken: (id: string) => api<void>(`/api-tokens/${id}`, { method: "DELETE" }),
  users: () => api<Array<Record<string, unknown>>>("/users"),
  inviteUser: (body: object) =>
    api<Record<string, unknown>>("/users", { method: "POST", body: JSON.stringify(body) }),
  teams: () => api<Array<Record<string, unknown>>>("/teams"),
  createTeam: (name: string) =>
    api<Record<string, unknown>>("/teams", { method: "POST", body: JSON.stringify({ name }) }),
  // Teams are a roster: joining one grants nothing, so membership carries no role.
  teamMembers: (teamId: string) =>
    api<Array<Record<string, unknown>>>(`/teams/${teamId}/members`),
  addTeamMember: (teamId: string, userId: string) =>
    api<Record<string, unknown>>(`/teams/${teamId}/members`, {
      method: "POST",
      body: JSON.stringify({ user_id: userId }),
    }),
  removeTeamMember: (teamId: string, userId: string) =>
    api<void>(`/teams/${teamId}/members/${userId}`, { method: "DELETE" }),
  roles: () => api<Array<Record<string, unknown>>>("/roles"),
  permissions: () => api<Array<Record<string, unknown>>>("/permissions"),
  createRole: (body: object) =>
    api<Record<string, unknown>>("/roles", { method: "POST", body: JSON.stringify(body) }),
  plugins: () => api<Array<Record<string, unknown>>>("/plugins"),
  rulePacks: () => api<Array<Record<string, unknown>>>("/rule-packs"),
  ruleVersions: (packId?: string) =>
    api<Array<Record<string, unknown>>>(
      `/rule-versions${packId ? `?pack_id=${encodeURIComponent(packId)}` : ""}`,
    ),
  createRuleVersion: (body: object) =>
    api<Record<string, unknown>>("/rule-versions", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  publishRuleVersion: (id: string) =>
    api<Record<string, unknown>>(`/rule-versions/${id}/publish`, { method: "POST" }),
  simulateRule: (body: { model_id: string; yaml_text?: string; rule_version_id?: string }) =>
    api<{
      model_id: string;
      hit_count: number;
      hits: Array<Record<string, unknown>>;
      read_only: boolean;
      note?: string;
    }>("/rules/simulate", { method: "POST", body: JSON.stringify(body) }),
  renameOrganization: (name: string) =>
    api<Record<string, unknown>>("/organization", {
      method: "PATCH",
      body: JSON.stringify({ name }),
    }),
  riskModels: () => api<Array<Record<string, unknown>>>("/risk-models"),
  createRiskModel: (body: object) =>
    api<Record<string, unknown>>("/risk-models", { method: "POST", body: JSON.stringify(body) }),
  setDefaultRiskModel: (id: string) =>
    api<Record<string, unknown>>(`/risk-models/${id}/default`, { method: "POST" }),
  /** Renames an organization's own risk model (a global one is copied first, then renamed). */
  renameRiskModel: (id: string, name: string) =>
    api<Record<string, unknown>>(`/risk-models/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ name }),
    }),
  /** Removes an organization's own risk model. The organization default is refused. */
  deleteRiskModel: (id: string) => api<void>(`/risk-models/${id}`, { method: "DELETE" }),
  /** The model's own release policy, and whether it is the model's or the platform default. */
  gatePolicy: (modelId: string) =>
    api<{ policy: Record<string, unknown>; is_custom: boolean; updated_at?: string | null }>(
      `/threat-models/${modelId}/gate-policy`,
    ),
  /** Stores a release policy (`null` clears it, restoring the platform defaults). */
  putGatePolicy: (modelId: string, policy: Record<string, unknown> | null) =>
    api<{ policy: Record<string, unknown>; is_custom: boolean; updated_at?: string | null }>(
      `/threat-models/${modelId}/gate-policy`,
      { method: "PUT", body: JSON.stringify({ policy }) },
    ),
  projectMembers: (projectId: string) =>
    api<Array<Record<string, unknown>>>(`/projects/${projectId}/members`),
  addProjectMember: (projectId: string, body: object) =>
    api<Record<string, unknown>>(`/projects/${projectId}/members`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  removeProjectMember: (projectId: string, userId: string) =>
    api<void>(`/projects/${projectId}/members/${userId}`, { method: "DELETE" }),
  modelMembers: (modelId: string) =>
    api<Array<Record<string, unknown>>>(`/threat-models/${modelId}/members`),
  addModelMember: (modelId: string, body: object) =>
    api<Record<string, unknown>>(`/threat-models/${modelId}/members`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  removeModelMember: (modelId: string, userId: string) =>
    api<void>(`/threat-models/${modelId}/members/${userId}`, { method: "DELETE" }),
  diff: (modelId: string, from: string, to: string) =>
    api<RevisionDiff>(`/threat-models/${modelId}/diff?from=${from}&to=${to}`),
  reports: (modelId: string) => api<Array<Record<string, unknown>>>(`/threat-models/${modelId}/reports`),
};

export type DiffEntry = { id: string; label: string };
export type ChangedEntry = { id: string; label: string; fields: string[] };
export type EntityDiff = {
  added: DiffEntry[];
  removed: DiffEntry[];
  changed: ChangedEntry[];
};
export type RevisionDiff = {
  from_revision: number;
  to_revision: number;
  scope: string;
  note: string;
  elements: EntityDiff;
  flows: EntityDiff;
  boundaries: EntityDiff;
  threats?: EntityDiff;
  risks?: EntityDiff;
  candidates?: EntityDiff;
  controls?: EntityDiff;
  findings?: EntityDiff;
  remediations?: EntityDiff;
  assets?: EntityDiff;
  data?: EntityDiff;
  comments?: EntityDiff;
  references?: EntityDiff;
  rule_exceptions?: EntityDiff;
  treatments?: EntityDiff;
  verifications?: EntityDiff;
  evidence?: EntityDiff;
  added_elements: string[];
  removed_elements: string[];
};

export type AnalysisRun = {
  id: string;
  model_id: string;
  job_id?: string | null;
  status: string;
  rule_pack_version?: string | null;
  risk_model_version?: string | null;
  summary_json?: string;
};

export type JobRecord = {
  id: string;
  status: string;
  progress: number;
  error?: string | null;
};

export type Issue = { level: string; code: string; message: string; path?: string };
export type ArchitectureDiff = {
  elements: EntityDiff;
  flows: EntityDiff;
  boundaries: EntityDiff;
};
export type ImportDraft = {
  id: string;
  model_id: string;
  status: string;
  format: string;
  can_commit: boolean;
  issues: Issue[];
  diff: ArchitectureDiff;
  summary: { elements: number; flows: number; boundaries: number };
};
export type PresenceEvent = {
  model_id: string;
  user_id: string;
  display_name: string;
  action: string;
  selection?: string | null;
  at: string;
};

export type AgentSession = {
  id: string;
  model_id: string;
  mode: string;
  title?: string | null;
  created_at: string;
  updated_at: string;
};

export type AgentMessage = {
  id: string;
  session_id: string;
  role: string;
  content: string;
  tool_results?: unknown;
  created_at: string;
};

export type IntegrationConnector = {
  id: string;
  organization_id: string;
  kind: string;
  name: string;
  base_url: string;
  project_key?: string | null;
  secret_ref?: string | null;
  enabled: number;
  config_json: string;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export type IntegrationDryRun = {
  connector_id: string;
  kind: string;
  action: string;
  payload: Record<string, unknown>;
  note: string;
};

export type IntegrationIssueResult = {
  connector_id: string;
  kind: string;
  action: string;
  issue_key: string;
  issue_url: string;
  reference_id: string;
  note: string;
};

export type AttackCatalogMeta = {
  spec_version: string;
  domain: string;
  source: string;
  tactic_count: number;
  technique_count: number;
  imported_at: string;
  imported_by?: string | null;
  source_sha256: string;
};
export type AttackCoverageTechnique = {
  key: string;
  name: string;
  revoked: boolean;
  status: "none" | "candidate" | "threat";
  candidate_ids: string[];
  threat_ids: string[];
  subtechniques: AttackCoverageTechnique[];
};
export type AttackCoverageTactic = {
  key: string;
  short_name: string;
  name: string;
  techniques: AttackCoverageTechnique[];
};

export type AttackPathHop = {
  from_id: string;
  to_id: string;
  flow_id?: string | null;
  inferred_techniques: string[];
  rationale: string;
};
export type AttackPath = {
  id: string;
  entry_id: string;
  target_id: string;
  element_ids: string[];
  hops: AttackPathHop[];
  technique_keys: string[];
  crosses_trust_boundary: boolean;
  summary: string;
};
export type AttackPathReport = {
  model_id: string;
  paths: AttackPath[];
  entry_count: number;
  target_count: number;
};
export type AttackCoverage = {
  spec_version: string;
  domain: string;
  tactics: AttackCoverageTactic[];
};
export type Candidate = {
  id: string;
  title: string;
  status: string;
  severity: string;
  rule_id: string;
  rule_pack_version?: string | null;
  evidence_json: string;
  explanation_json: string;
  recommendations_json: string;
  affected_element_ids_json: string;
  suppression_reason?: string | null;
  suppression_expires_at?: string | null;
  assignee?: string | null;
};

export type Architecture = {
  elements: Array<{
    id: string;
    type: string;
    subtype?: string | null;
    name: string;
    description?: string | null;
    position_x: number;
    position_y: number;
    width: number;
    height: number;
    tags_json: string;
    properties_json: string;
  }>;
  flows: Array<{
    id: string;
    source_id: string;
    target_id: string;
    name?: string | null;
    protocol?: string | null;
    authentication_json: string;
    encryption_json: string;
    data_ids_json?: string;
    properties_json: string;
  }>;
  boundaries: Array<{
    id: string;
    name: string;
    parent_id?: string | null;
    position_x: number;
    position_y: number;
    width: number;
    height: number;
    properties_json?: string;
  }>;
  memberships: Array<{ boundary_id: string; element_id: string }>;
};

export type ArchitectureWrite = {
  elements: Array<{
    id?: string;
    type: string;
    subtype?: string;
    name: string;
    description?: string;
    position?: { x: number; y: number };
    size?: { width: number; height: number };
    properties?: unknown;
    boundary_ids?: string[];
  }>;
  flows: Array<{
    id?: string;
    source_id: string;
    target_id: string;
    name?: string;
    protocol?: string;
    authentication?: unknown;
    encryption?: unknown;
    data_ids?: string[];
    properties?: unknown;
  }>;
  boundaries: Array<{
    id?: string;
    name: string;
    parent_id?: string | null;
    position?: { x: number; y: number };
    size?: { width: number; height: number };
    member_ids?: string[];
    properties?: unknown;
  }>;
};

function parseIdList(raw?: string): string[] {
  try {
    const value = JSON.parse(raw || "[]") as unknown;
    if (!Array.isArray(value)) return [];
    return value.filter((id): id is string => typeof id === "string" && id.trim().length > 0);
  } catch {
    return [];
  }
}

export function toWrite(arch: Architecture): ArchitectureWrite {
  return {
    elements: arch.elements.map((el) => ({
      id: el.id,
      type: el.type,
      subtype: el.subtype ?? undefined,
      name: el.name,
      description: el.description ?? undefined,
      position: { x: el.position_x, y: el.position_y },
      size: { width: el.width, height: el.height },
      properties: JSON.parse(el.properties_json || "{}"),
      boundary_ids: arch.memberships.filter((m) => m.element_id === el.id).map((m) => m.boundary_id),
    })),
    flows: arch.flows.map((f) => ({
      id: f.id,
      source_id: f.source_id,
      target_id: f.target_id,
      name: f.name ?? undefined,
      protocol: f.protocol ?? undefined,
      authentication: JSON.parse(f.authentication_json || "{}"),
      encryption: JSON.parse(f.encryption_json || "{}"),
      data_ids: parseIdList(f.data_ids_json),
      properties: JSON.parse(f.properties_json || "{}"),
    })),
    boundaries: arch.boundaries.map((b) => ({
      id: b.id,
      name: b.name,
      parent_id: b.parent_id,
      position: { x: b.position_x, y: b.position_y },
      size: { width: b.width, height: b.height },
      member_ids: arch.memberships.filter((m) => m.boundary_id === b.id).map((m) => m.element_id),
      properties: JSON.parse(b.properties_json || "{}"),
    })),
  };
}
