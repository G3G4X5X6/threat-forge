# Findings Center Work Inbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expand Findings Center into the organization work queue by listing pending Threat Candidates (deep-link only) above the existing findings and open-remediation tables.

**Architecture:** Add tenant-scoped `GET /api/v1/candidates` that INNER JOINs models and projects and returns only `status = 'candidate'` rows without evidence JSON. Findings Center renders that list and deep-links to `/models/{id}?tab=candidates&selected={id}`. Workspace already honors `?tab=`; it also applies `?selected=` to `selectedId`. Accept/reject/suppress stay on the model Review tab.

**Tech Stack:** Rust, Axum, SQLx, SQLite, utoipa, React 19, TypeScript, React Router, TanStack Query, Zustand, Vitest.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-09-18-work-inbox-design.md`
- Expand `/findings`; do **not** add `/work` or candidate tables on Projects
- Inbox is deep-link only: **no** Accept / Reject / Suppress / evidence panels on Findings Center
- Three queues only: pending candidates + existing findings + existing open remediation. Open risks stay on the model; `open_risks` on Projects stays plain text
- Do **not** change dashboard JSON count fields
- Do **not** touch Analysis Policy, import draft/review, or E2E
- `GET /api/v1/threat-models/{id}/candidates` and `POST /candidates/{id}/accept|reject|suppress` stay unchanged
- Never add a repository method that loads a candidate by id without tenant context
- Nav label and Command Palette stay **Findings** / **Go to findings center**
- TDD; frequent commits; do not push unless asked

## File map

| File | Responsibility |
|------|----------------|
| `src/domain/mod.rs` | `CandidateInboxItem` (no evidence/explanation JSON) |
| `src/application/v1.rs` | `list_candidates_inbox`: tenant + `project.read` + `status='candidate'` |
| `src/api.rs` | `GET /candidates` handler, route, utoipa path |
| `tests/v1.rs` | Inbox list / post-accept absence / tenant isolation / 401 / OpenAPI path |
| `web/src/lib/inbox.ts` | Review href, selected query parse, Projects work-hint links |
| `web/src/lib/inbox.test.ts` | Unit tests for those helpers |
| `web/src/api.ts` | `client.candidatesInbox()` |
| `web/src/pages/FindingsCenterPage.tsx` | Candidates table (`id="candidates"`) above findings |
| `web/src/pages/ProjectsPage.tsx` | Hash links for candidate/finding/remediation counts |
| `web/src/pages/WorkspacePage.tsx` | Apply `?selected=` to `selectedId` |
| `web/src/pages/inbox-pages.test.ts` | Source-scan wiring tests (no RTL) |
| `docs/07-frontend-design.md` | Findings Center queues + deep link |
| `docs/16-api-specification.md` | Org inbox `GET /candidates` |

---

### Task 1: `GET /api/v1/candidates`

**Files:**
- Modify: `src/domain/mod.rs` (after `FindingInboxItem`)
- Modify: `src/application/v1.rs`
- Modify: `src/api.rs` (`ApiDoc` paths, router, handler next to `list_findings_inbox`)
- Modify: `tests/v1.rs`

**Interfaces:**
- Consumes: existing `TenantCtx`, `Permission::ProjectRead`, `threat_candidates` / `threat_models` / `projects` tables, `TestApp` in `tests/v1.rs`
- Produces:

```rust
pub struct CandidateInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub title: String,
    pub severity: String,
    pub rule_id: String,
    pub status: String,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub updated_at: String,
}

pub async fn list_candidates_inbox(
    pool: &SqlitePool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::CandidateInboxItem>>
```

- [ ] **Step 1: Write the failing API test**

Add this sibling of `findings_and_remediation_inbox_are_org_scoped` in `tests/v1.rs` (do not fold it into that test — that test accepts a candidate before listing findings):

```rust
#[tokio::test]
async fn candidates_inbox_lists_pending_org_rows() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, _) = app.json("GET", "/api/v1/candidates", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inbox Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Inbox Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, empty) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty.as_array().unwrap().len(), 0, "{empty}");

    let (status, put_body) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "internet", "type": "external_entity", "name": "Internet", "position": {"x": 40, "y": 40}},
                    {
                        "id": "api",
                        "type": "process",
                        "name": "API",
                        "position": {"x": 220, "y": 40},
                        "properties": {
                            "internet_exposed": true,
                            "authentication": {"required": false}
                        }
                    }
                ],
                "flows": [
                    {
                        "id": "f1",
                        "source_id": "internet",
                        "target_id": "api",
                        "protocol": "https"
                    }
                ],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");
    let (status, analyze_body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyze_body}");

    let (status, inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    let rows = inbox.as_array().unwrap();
    assert!(!rows.is_empty(), "{inbox}");
    for row in rows {
        assert_eq!(row["status"], "candidate", "{row}");
        assert!(row.get("evidence_json").is_none(), "{row}");
        assert!(row.get("explanation_json").is_none(), "{row}");
        assert_eq!(row["project_name"], "Inbox Project");
        assert_eq!(row["model_name"], "Inbox Model");
        assert!(row["title"].as_str().unwrap().len() > 0);
        assert!(row["rule_id"].as_str().unwrap().len() > 0);
        assert_eq!(row["model_id"], model_id);
        assert_eq!(row["project_id"], project_id);
    }
    let candidate_id = rows[0]["id"].as_str().unwrap().to_string();

    let (status, accept_body) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accept_body}");

    let (status, after) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(
        after
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != candidate_id),
        "{after}"
    );

    let ts = threat_modeling::ids::now();
    let hash = threat_modeling::auth::hash_password("password123").unwrap();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind("org-other")
    .bind("Other Co")
    .bind("other-co")
    .bind(&ts)
    .bind(&ts)
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, organization_id, email, display_name, password_hash, role_id, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'role-owner', 'active', ?, ?)",
    )
    .bind("user-other")
    .bind("org-other")
    .bind("other@example.com")
    .bind("Other Owner")
    .bind(&hash)
    .bind(&ts)
    .bind(&ts)
    .execute(&app.pool)
    .await
    .unwrap();
    let (status, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "other@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let other_token = login["token"].as_str().unwrap();
    let (status, other_inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(other_token))
        .await;
    assert_eq!(status, StatusCode::OK, "{other_inbox}");
    assert!(other_inbox.as_array().unwrap().is_empty(), "{other_inbox}");
}
```

In the existing OpenAPI smoke test that already asserts `spec_text.contains("/api/v1/dashboard")`, add:

```rust
assert!(spec_text.contains("\"/api/v1/candidates\""));
```

Use the quoted path so it does not match `/api/v1/candidates/{id}/accept`.

- [ ] **Step 2: Run test to verify it fails**

```bash
cargo test --test v1 candidates_inbox_lists_pending_org_rows -- --nocapture
```

Expected: FAIL (404 or missing route / compile error). The OpenAPI assertion also fails until the utoipa path exists.

- [ ] **Step 3: Minimal implementation**

Add after `FindingInboxItem` in `src/domain/mod.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct CandidateInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub title: String,
    pub severity: String,
    pub rule_id: String,
    pub status: String,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub updated_at: String,
}
```

Add after `list_findings_inbox` in `src/application/v1.rs`:

```rust
pub async fn list_candidates_inbox(
    pool: &SqlitePool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::CandidateInboxItem>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(sqlx::query_as(
        "SELECT c.id, c.organization_id, c.model_id, c.title, c.severity, c.rule_id, c.status,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name,
                c.updated_at
         FROM threat_candidates c
         JOIN threat_models tm ON tm.id = c.model_id AND tm.organization_id = c.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = c.organization_id
         WHERE c.organization_id = ? AND c.status = 'candidate'
         ORDER BY c.updated_at DESC",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}
```

In `src/api.rs`:

1. Add `list_candidates_inbox` to `#[openapi(paths(...))]`.
2. Register the route next to the findings inbox:

```rust
.route("/candidates", get(list_candidates_inbox))
.route("/findings", get(list_findings_inbox))
```

3. Add the handler next to `list_findings_inbox`:

```rust
#[utoipa::path(get, path = "/api/v1/candidates")]
async fn list_candidates_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_candidates_inbox(&state.pool, &ctx).await?,
    )?))
}
```

Do **not** add `get_candidate` without `organization_id`. Do **not** select `evidence_json` or `explanation_json`.

- [ ] **Step 4: Run tests — pass**

```bash
cargo test --test v1 candidates_inbox_lists_pending_org_rows
cargo test --test v1 v1_token_dashboard_template_and_lifecycle
```

Expected: PASS. (`v1_token_dashboard_template_and_lifecycle` is the test that currently asserts OpenAPI path strings; if the OpenAPI assertion lives in a differently named test, run that one instead — it is the test around `GET /api/v1/openapi.json` that already checks `"/api/v1/dashboard"`.)

- [ ] **Step 5: Commit**

```bash
git add src/domain/mod.rs src/application/v1.rs src/api.rs tests/v1.rs
git commit -m "$(cat <<'EOF'
Add a tenant-scoped pending-candidate inbox endpoint.

EOF
)"
```

---

### Task 2: Inbox URL helpers

**Files:**
- Create: `web/src/lib/inbox.ts`
- Create: `web/src/lib/inbox.test.ts`

**Interfaces:**
- Consumes: dashboard count fields already on `client.dashboard()` (`open_candidates`, `open_findings`, `open_risks`, `open_remediation`)
- Produces:

```typescript
export function candidateReviewHref(modelId: string, candidateId: string): string
export function selectedQueryValue(raw: string | null | undefined): string | null
export type InboxWorkHint = { kind: "candidates" | "findings" | "risks" | "remediation"; text: string; href?: string }
export function inboxWorkHint(d: {
  open_candidates: number;
  open_findings: number;
  open_risks: number;
  open_remediation: number;
} | null | undefined): InboxWorkHint | null
```

- [ ] **Step 1: Write failing tests** in `web/src/lib/inbox.test.ts`

```typescript
import { describe, expect, it } from "vitest";
import { candidateReviewHref, inboxWorkHint, selectedQueryValue } from "./inbox";

describe("candidateReviewHref", () => {
  it("deep-links to the model Review tab with the candidate selected", () => {
    expect(candidateReviewHref("model-1", "cand-9")).toBe(
      "/models/model-1?tab=candidates&selected=cand-9",
    );
  });
});

describe("selectedQueryValue", () => {
  it("returns a trimmed id and ignores empty values", () => {
    expect(selectedQueryValue("cand-9")).toBe("cand-9");
    expect(selectedQueryValue("  cand-9  ")).toBe("cand-9");
    expect(selectedQueryValue("")).toBeNull();
    expect(selectedQueryValue("   ")).toBeNull();
    expect(selectedQueryValue(null)).toBeNull();
    expect(selectedQueryValue(undefined)).toBeNull();
  });
});

describe("inboxWorkHint", () => {
  it("links candidate, finding, and remediation counts; leaves risks as text", () => {
    expect(inboxWorkHint({ open_candidates: 2, open_findings: 1, open_risks: 1, open_remediation: 1 })).toEqual({
      kind: "candidates",
      href: "/findings#candidates",
      text: "2 candidates still need a human decision.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 3, open_risks: 1, open_remediation: 1 })).toEqual({
      kind: "findings",
      href: "/findings#findings",
      text: "3 findings are still open.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_risks: 4, open_remediation: 1 })).toEqual({
      kind: "risks",
      text: "4 open risks remain untreated.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_risks: 0, open_remediation: 5 })).toEqual({
      kind: "remediation",
      href: "/findings#remediation",
      text: "5 remediation tasks are still open.",
    });
    expect(inboxWorkHint({ open_candidates: 0, open_findings: 0, open_risks: 0, open_remediation: 0 })).toBeNull();
    expect(inboxWorkHint(undefined)).toBeNull();
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd web && npx vitest run src/lib/inbox.test.ts
```

Expected: FAIL because `./inbox` does not exist.

- [ ] **Step 3: Implement `web/src/lib/inbox.ts`**

```typescript
export function candidateReviewHref(modelId: string, candidateId: string): string {
  const params = new URLSearchParams({ tab: "candidates", selected: candidateId });
  return `/models/${modelId}?${params.toString()}`;
}

export function selectedQueryValue(raw: string | null | undefined): string | null {
  const value = (raw ?? "").trim();
  return value.length === 0 ? null : value;
}

export type InboxWorkHint = {
  kind: "candidates" | "findings" | "risks" | "remediation";
  text: string;
  href?: string;
};

export function inboxWorkHint(
  d:
    | {
        open_candidates: number;
        open_findings: number;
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
      href: "/findings#candidates",
      text: `${d.open_candidates} candidates still need a human decision.`,
    };
  }
  if (d.open_findings > 0) {
    return {
      kind: "findings",
      href: "/findings#findings",
      text: `${d.open_findings} findings are still open.`,
    };
  }
  if (d.open_risks > 0) {
    return {
      kind: "risks",
      text: `${d.open_risks} open risks remain untreated.`,
    };
  }
  if (d.open_remediation > 0) {
    return {
      kind: "remediation",
      href: "/findings#remediation",
      text: `${d.open_remediation} remediation tasks are still open.`,
    };
  }
  return null;
}
```

- [ ] **Step 4: Run tests — pass**

```bash
cd web && npx vitest run src/lib/inbox.test.ts
```

Expected: PASS. Confirm `candidateReviewHref` query order is `tab` then `selected` (`URLSearchParams` insertion order).

- [ ] **Step 5: Commit**

```bash
git add web/src/lib/inbox.ts web/src/lib/inbox.test.ts
git commit -m "$(cat <<'EOF'
Add Findings inbox deep-link and work-hint helpers.

EOF
)"
```

---

### Task 3: Findings Center candidates table

**Files:**
- Modify: `web/src/api.ts` (`client.candidatesInbox`)
- Modify: `web/src/pages/FindingsCenterPage.tsx`
- Create: `web/src/pages/inbox-pages.test.ts`

**Interfaces:**
- Consumes: `client.candidatesInbox()`, `candidateReviewHref(modelId, candidateId)`
- Produces: Findings Center first table `id="candidates"`; Open and model name hrefs contain `tab=candidates` and `selected=`; findings wrap `id="findings"`; remediation wrap `id="remediation"`; kicker copy as specified; no Accept/Reject/Suppress controls

- [ ] **Step 1: Write failing source-scan tests** in `web/src/pages/inbox-pages.test.ts`

```typescript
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
    expect(findings).toContain('id="findings"');
    expect(findings).toContain('id="remediation"');
    expect(findings).toContain("No candidates waiting for review.");
    expect(findings).toContain(
      "Organization queue for candidates awaiting review, findings, and open remediation.",
    );
    expect(findings).toContain("candidatesInbox");
    expect(findings).toContain("candidateReviewHref");
    expect(findings).not.toMatch(/accept|reject|suppress/i);
    const candidatesBlock = findings.slice(
      findings.indexOf('id="candidates"'),
      findings.indexOf('id="findings"'),
    );
    expect(candidatesBlock).toContain("Open");
    expect(findings.indexOf('id="candidates"')).toBeLessThan(findings.indexOf('id="findings"'));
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
```

Leave the Projects and Workspace describes in this file now; they fail until Task 4. **Only run the Findings describe in this task:**

```bash
cd web && npx vitest run src/pages/inbox-pages.test.ts -t "lists pending candidates"
```

- [ ] **Step 2: Run that test — expect FAIL** (`candidatesInbox` / `id="candidates"` missing).

- [ ] **Step 3: Wire the page**

In `web/src/api.ts`, next to `findingsInbox`:

```typescript
candidatesInbox: () => api<Array<Record<string, unknown>>>("/candidates"),
findingsInbox: () => api<Array<Record<string, unknown>>>("/findings"),
```

In `FindingsCenterPage.tsx`:

- Import `candidateReviewHref` from `../lib/inbox`.
- Add `const candidates = useQuery({ queryKey: ["candidates-inbox"], queryFn: client.candidatesInbox });`
- Replace the kicker with: `Organization queue for candidates awaiting review, findings, and open remediation.`
- Insert the candidates section **above** the finding status filter row.
- Put `id="findings"` on the existing findings `div.table-wrap`.
- Put `id="remediation"` on the existing remediation `div.table-wrap`.
- Do not apply the finding status filter to candidates.
- Do not add Accept/Reject/Suppress.

Candidates section (insert as the first body block after `page-head`):

```tsx
        <h2 className="display" style={{ fontSize: 22 }}>
          Candidates
        </h2>
        <p className="kicker">Pending rule hits waiting for a human decision on the model.</p>
        {candidates.isError && (
          <QueryError
            message={(candidates.error as Error).message}
            onRetry={() => void candidates.refetch()}
          />
        )}
        {candidates.isLoading && <div className="busy">Loading candidates…</div>}
        {!candidates.isLoading && !candidates.isError && (
          <div className="table-wrap" id="candidates">
            <table className="table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Project</th>
                  <th>Model</th>
                  <th>Updated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(candidates.data ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={7} className="muted">
                      No candidates waiting for review.
                    </td>
                  </tr>
                ) : (
                  (candidates.data ?? []).map((row) => {
                    const href = candidateReviewHref(String(row.model_id), String(row.id));
                    return (
                      <tr key={String(row.id)}>
                        <td>{String(row.title)}</td>
                        <td>
                          <span className="chip">{prettyStatus(String(row.severity))}</span>
                        </td>
                        <td className="mono">{String(row.rule_id)}</td>
                        <td>{String(row.project_name)}</td>
                        <td>
                          <Link className="model-name-link" to={href}>
                            {String(row.model_name)}
                          </Link>
                        </td>
                        <td className="mono">{String(row.updated_at ?? "").slice(0, 19)}</td>
                        <td>
                          <Link className="btn" to={href}>
                            Open
                          </Link>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
```

Keep the existing findings filter + table and remediation table. Only add the two `id` attributes on their `table-wrap` divs.

- [ ] **Step 4: Run Findings wiring test — pass**

```bash
cd web && npx vitest run src/pages/inbox-pages.test.ts -t "lists pending candidates"
cd web && npx tsc -b --pretty false
```

Expected: the Findings describe PASSES. The Projects/Workspace describes in the same file may still FAIL until Task 4 — do not “fix” them by weakening assertions.

- [ ] **Step 5: Commit**

```bash
git add web/src/api.ts web/src/pages/FindingsCenterPage.tsx web/src/pages/inbox-pages.test.ts
git commit -m "$(cat <<'EOF'
Show pending candidates in Findings Center with Review deep links.

EOF
)"
```

---

### Task 4: Projects hash links + workspace `?selected=`

**Files:**
- Modify: `web/src/pages/ProjectsPage.tsx`
- Modify: `web/src/pages/WorkspacePage.tsx`

**Interfaces:**
- Consumes: `inboxWorkHint`, `selectedQueryValue`
- Produces: Projects kicker uses `Link` when `href` is set; `open_risks` remains text; `WorkspacePage` calls `setSelectedId` from `?selected=` without toasts

- [ ] **Step 1: Confirm remaining inbox-pages tests still fail**

```bash
cd web && npx vitest run src/pages/inbox-pages.test.ts
```

Expected: Findings describe PASS; “links candidate, finding, and remediation counts” FAIL; “applies selected from the query string” FAIL.

- [ ] **Step 2: Implement Projects kicker**

Replace the `workHint` `useMemo` and kicker in `ProjectsPage.tsx`:

```tsx
import { inboxWorkHint } from "../lib/inbox";
```

```tsx
  const workHint = useMemo(() => inboxWorkHint(dashboard.data), [dashboard.data]);
```

```tsx
            <p className="kicker">
              {workHint ? (
                workHint.href ? (
                  <Link to={workHint.href}>{workHint.text}</Link>
                ) : (
                  workHint.text
                )
              ) : (
                "Open a model to draw the architecture and run analysis."
              )}
            </p>
```

Priority stays candidates → findings → risks (plain text) → remediation. Do not render a `/work` route.

- [ ] **Step 3: Implement workspace `selected`**

In `WorkspacePage.tsx` default export, import `selectedQueryValue` and add `setSelectedId` next to `setTab`. Replace the existing tab `useEffect` (the one that currently returns early when `tab` is missing) with:

```tsx
  const setSelectedId = useUi((s) => s.setSelectedId);
  useEffect(() => {
    const requested = searchParams.get("tab");
    if (requested && TABS.some((item) => item.id === requested)) {
      setTab(requested as WorkspaceTab);
    }
    const selected = selectedQueryValue(searchParams.get("selected"));
    if (selected) setSelectedId(selected);
  }, [searchParams, setTab, setSelectedId]);
```

Unknown `selected` values still open Review when `tab=candidates`; `CandidatesPanel` already falls back with `rows.find((c) => c.id === selectedId) ?? rows[0]`. Do **not** toast.

- [ ] **Step 4: Run frontend tests — pass**

```bash
cd web && npx vitest run src/lib/inbox.test.ts src/pages/inbox-pages.test.ts
cd web && npx tsc -b --pretty false
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add web/src/pages/ProjectsPage.tsx web/src/pages/WorkspacePage.tsx
git commit -m "$(cat <<'EOF'
Deep-link Projects counts and workspace selection into the work inbox.

EOF
)"
```

---

### Task 5: Docs

**Files:**
- Modify: `docs/07-frontend-design.md`
- Modify: `docs/16-api-specification.md`

**Interfaces:**
- Consumes: shipped API and UI from Tasks 1–4
- Produces: docs that match the spec; no dashboard JSON field changes

- [ ] **Step 1: Update `docs/07-frontend-design.md`**

Replace the Findings Center bullet:

```markdown
- Findings Center (`/findings`) lists pending Threat Candidates (deep link to the model Review tab via `?tab=candidates&selected=`), organization-wide findings, and open remediation. Candidate accept/reject/suppress stays on the model. Projects count hints link to `/findings#candidates`, `#findings`, and `#remediation`; open risks stay on the model.
```

- [ ] **Step 2: Update `docs/16-api-specification.md`**

In Resource groups, extend the Candidates mention so it includes the org inbox. Change the groups line from listing `Candidates` to:

```markdown
Auth, Organizations, Teams, Users, Roles, Permissions, Projects, Threat Models, Revisions, Snapshots, Architecture Elements, Data Flows, Boundaries, Threats, Candidates (`GET /candidates` org inbox of `status=candidate` rows; per-model `GET /threat-models/{id}/candidates` unchanged), Risks, Controls, Evidence, Findings, Remediation Tasks, Libraries, Rule Packs, Analysis Runs, Jobs, Reports, Imports/Exports, Diagram (`GET /threat-models/{id}/diagram`), Audit, API Tokens.
```

- [ ] **Step 3: Commit**

```bash
git add docs/07-frontend-design.md docs/16-api-specification.md
git commit -m "$(cat <<'EOF'
Document the organization candidate inbox on Findings Center.

EOF
)"
```

---

## Self-review

| Spec requirement | Task |
|------------------|------|
| `GET /api/v1/candidates`, tenant + `project.read`, `status=candidate`, JOIN models/projects, `updated_at DESC`, `200 []` | Task 1 |
| `CandidateInboxItem` fields; no evidence/explanation JSON | Task 1 |
| Unauthenticated 401; second tenant empty | Task 1 |
| No get-by-id without tenant | Task 1 (not added) |
| Per-model candidates + accept/reject/suppress unchanged | Task 1 (untouched) |
| Findings Center candidates table above findings; copy; Open deep link | Task 2 href + Task 3 |
| `id="candidates"|"findings"|"remediation"` | Task 3 |
| Nav / palette labels unchanged | no file change (`Shell.tsx` / `CommandPalette.tsx`) |
| Projects hash links; `open_risks` text | Task 2 + Task 4 |
| Workspace `?selected=` → `selectedId`; empty ignored; no toast | Task 2 + Task 4 |
| Dashboard JSON unchanged | no dashboard struct change |
| Docs 07 + 16 | Task 5 |
| No `/work`, no E2E, no Analysis Policy | omitted |
