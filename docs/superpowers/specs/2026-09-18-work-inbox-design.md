# Design: Findings Center work inbox (candidates)

**Date:** 2026-09-18  
**Status:** Approved  
**Surface:** `GET /api/v1/candidates`, Findings Center (`/findings`), Projects count links, workspace `?selected=`

## Goal

Turn Findings Center into the organization work queue for human review: pending Threat Candidates plus the existing findings and open-remediation tables. Engineers can jump from that list into the model Review tab. Canvas stays a projection; Candidate accept/reject stays on the model.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| Where | Expand `/findings`; no `/work` route |
| Candidate actions | Deep-link only; no Accept/Reject/Suppress on the inbox |
| Queues | Pending candidates + existing findings + existing open remediation. Open risks stay on the model. |

## Non-goals

- New `/work` page or candidate tables on Projects
- Inbox Accept/Reject/Suppress or evidence/explanation panels
- Organization-wide risk inbox
- Changing dashboard JSON count fields
- Import draft/review, Analysis Policy
- E2E

## API

`GET /api/v1/candidates`

- Auth and `project.read`, same as `GET /findings`.
- Tenant filter: `threat_candidates.organization_id = ctx.organization_id`.
- Rows: `status = 'candidate'` only.
- Join `threat_models` and `projects` on id **and** `organization_id`.
- Order: `updated_at DESC`.
- Empty list: `200` `[]`.
- Unauthenticated: existing `401`. No access: existing authorization failure.

Response item (`CandidateInboxItem`):

| Field | Notes |
|-------|--------|
| `id` | Candidate id |
| `organization_id` | Tenant |
| `model_id` | |
| `title` | |
| `severity` | |
| `rule_id` | |
| `status` | Always `candidate` |
| `model_name` | |
| `project_id` | |
| `project_name` | |
| `updated_at` | |

Do not include `evidence_json` / `explanation_json`. Per-model `GET /threat-models/{id}/candidates` is unchanged. Action routes `POST /candidates/{id}/accept|reject|suppress` stay as they are.

Never add a repository method that loads a candidate by id without tenant context.

## UI

Findings Center page head kicker: organization queue for candidates awaiting review, findings, and open remediation. Nav label and Command Palette stay **Findings** / **Go to findings center**.

**Candidates table** (above findings), `id="candidates"`:

Title, Severity, Rule, Project, Model, Updated, Open.

Open and the model name link to `/models/{model_id}?tab=candidates&selected={id}`.

Empty: `No candidates waiting for review.`

Findings (`id="findings"`) and open remediation (`id="remediation"`) stay. Workspace already honors `?tab=`; it also reads `selected` and calls `setSelectedId`. Unknown `selected` still opens Review, no error toast.

**Projects:** the work hint turns `open_candidates`, `open_findings`, and `open_remediation` into links to `/findings#candidates`, `#findings`, `#remediation`. `open_risks` stays plain text.

## Data flow

1. Analyze inserts candidates as today.
2. Inbox lists tenant-scoped pending rows.
3. Open loads the workspace Review tab and selects that candidate.
4. Accept/reject/suppress on the model remove or keep the row per existing status rules (`candidate` only in the inbox).

## Error handling

- Same 401 / permission behavior as findings inbox.
- Missing model join is impossible if FKs hold; omit orphan rows via INNER JOIN.
- Invalid `tab` / `selected` query values: ignore `selected` if empty; invalid `tab` already ignored.

## Testing

API (`tests/v1.rs`, extend the org-scoped inbox test or add a sibling):

- After Analyze, `GET /candidates` includes the pending row with title, `rule_id`, `model_name`, `project_name`; all `status` values are `candidate`.
- After accept, that id is absent.
- A second tenant’s token does not see the first tenant’s rows.

Frontend:

- Findings page lists a Candidates table whose Open href contains `tab=candidates` and `selected=`.
- Projects count hint links to `/findings#candidates` (and findings/remediation hashes).
- Workspace applies `selected` from the query string to `selectedId`.

## Docs

- `docs/07-frontend-design.md`: Findings Center lists pending candidates (deep link to Review) plus findings and open remediation.
- `docs/16-api-specification.md`: Candidates group includes org inbox `GET /candidates`.

## Keyboard / UI copy

| Action | Where |
|--------|--------|
| Scan pending candidates | Findings Center, first table |
| Open Review for one candidate | Open link / model name |
| Accept / reject / suppress | Model Review tab (unchanged) |
| Jump from Projects counts | Links to `/findings#…` |
