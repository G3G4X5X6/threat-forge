> **2.0.23** makes the model Risks tab's "only the ones blocking the release" view include an accepted risk whose review date has passed. The release gate refuses release over an expired acceptance, whatever the risk's band, and the Findings Center Risks queue, dashboard `open_risks`, and the technical report already treat it as open work. The Risks tab marks such a risk `accepted (expired …)`, but the blocking view counted only open rows at the gate's default `high` threshold and treated every `accepted` risk as settled, so an expired acceptance was left out of the view and its count, and a reviewer narrowing the table to what blocks the release could miss it. The view and its count now keep an accepted risk whose latest review date is before today (UTC), compared as text the way the gate compares it, at any band. An acceptance with no review date, or one whose review date is today or later, stays out of the view, and which risks the table lists without the filter does not change. Like the rest of that view, it reads the gate's default policy: a model policy that turns off blocking expired acceptances is not consulted.

> **2.0.22** makes the technical report rendered from a model file list the same rule exceptions as the stored technical report. The stored report lists only active rule exceptions, because an expired one no longer skips its rule, and the report documentation says expired exceptions are omitted. `threat-forge report` renders a technical report straight from a canonical model file, and it listed every rule exception in the file, so an expired exception appeared as `RULE — reason (expires 2020-01-01)`, as if it still skipped the rule. The file report now keeps a rule exception only while it is active, using the same rule as the stored report and the Review tab: a blank expiry never expires, a `YYYY-MM-DD` expiry stays active through that UTC day, and an RFC3339 expiry is active while it is still after now. An RFC3339 expiry with an offset is read in UTC before that check, the way import stores it. An expiry the import check would reject is compared as written. Active exceptions, including ones that never expire, are listed as before, and the file itself is not changed.

> **2.0.21** clears the earlier suppression reason when a candidate whose suppression has expired is accepted. Such a candidate is pending review again and keeps the stored suppression reason as the record of the earlier decision, and 2.0.20 cleared the earlier `suppression_expires_at` when it was accepted or rejected. Accepting it, though, left `suppression_reason` on the row, so the Review tab candidate detail still showed `Review reason: <earlier suppression reason>` on the accepted candidate. Reject already writes the rejection reason into `suppression_reason`, so a rejected candidate shows its own reason. Accept, singly and through `POST /candidates/bulk`, now sets `suppression_reason` to null in the same update that clears the expiry. A candidate can be accepted only while it is pending review, so the reason of an active suppression is never cleared, a reopened candidate that is still pending keeps the earlier reason, and suppressing it again records the new suppression's own reason. Which candidates can be reviewed does not change. Reports, search, and the Findings Center do not show a candidate's suppression reason. Model export does carry `suppression_reason`, so an accepted candidate no longer exports the earlier suppression reason. Rows already accepted with a leftover reason are not migrated, and the detail still shows that reason on them, because an import, draft commit, snapshot restore, or template apply can store an accepted candidate with a `suppression_reason`, and that stored value is kept as the file recorded it and stays visible.

> **2.0.20** clears the earlier suppression expiry when a candidate whose suppression has expired is accepted or rejected. Such a candidate is pending review again and keeps the stored suppression reason and `suppression_expires_at` as the record of the earlier decision, and it can then be accepted or rejected, singly or through `POST /candidates/bulk`. Those updates set the new status but left `suppression_expires_at` on the row, so the Review tab candidate detail could still show the old expiry beside the review reason, and since 2.0.19 it labelled that old expiry as expired. Accept and reject, singly and in bulk, now set `suppression_expires_at` to null in the same update. A candidate can be accepted or rejected only while it is pending review, so an expiry that still belongs to an active suppression is never cleared, and suppressing a reopened candidate again still records the new suppression's own expiry. Which candidates can be reviewed does not change. Rows already accepted or rejected with a leftover expiry are not migrated, because an import, draft commit, snapshot restore, or template apply can also store an accepted or rejected candidate with a suppression expiry, and that stored value is kept as the file recorded it. Instead, the Review tab candidate detail shows a suppression expiry only while the candidate is suppressed or pending review, so a leftover expiry on an accepted or rejected candidate is no longer shown as if it still described a suppression.

> **2.0.19** shows an expired candidate suppression as expired on the Review tab. When a suppression passes its `suppression_expires_at`, the candidate is pending review again and keeps the stored reason and expiry as the record of the earlier decision, but the candidate detail still read `· expires …` or `Suppression expires …`. The detail now reads `· expired … (earlier suppression no longer holds)` after the review reason, or `Suppression expired … (earlier suppression no longer holds)` when there is no reason, once the expiry has passed, in the style of the rule exception label `expired … (no longer skips the rule)`. The check follows the backend `suppression_has_expired` rule: a `YYYY-MM-DD` date expires when it is before today (UTC date) and stays active through that day, and an RFC3339 timestamp expires when it is at or before now. A suppression that is still active keeps `expires`. Which candidates are listed and their review status do not change. Search hits for candidates and the Findings Center Candidates queue show only the rule and status, not the suppression expiry, so they needed no change.

> **2.0.18** shows an expired acceptance as expired on the model Risks tab. The risk list and the risk inspector now read `accepted (expired …)` when the risk is accepted and the review date on its latest treatment has passed, the wording search, the Findings Center Risks queue, and the technical report already use; `GET /threat-models/{id}/risks` and the risk returned by treat, the status patch, override, and rescore now carry `accept_expires_at`, the review date on the latest treatment. In the treatment history, the review date on the latest treatment reads `· expired …` once that date is before today and the risk is still accepted, compared as text the way the release gate compares it. Only the latest treatment decides whether an acceptance has expired, so an older treatment row keeps `· expires …` as the review date that treatment recorded. Which risks and treatments are listed does not change, and a review date of today or later still reads as not expired.

> **2.0.17** checks the acceptance review date and shows an expired acceptance as expired outside the technical report. `POST /risks/{id}/treat` and `PATCH /risks/{id}/status` now check `accept_expires_at` the way suppression and rule exception expiry are checked: a `YYYY-MM-DD` date or an RFC3339 timestamp is accepted and kept as written, and anything else is rejected with 400 before a treatment is recorded. The value is not converted to UTC, because acceptance expiry compares the stored review date with today as text, so rewriting an RFC3339 timestamp with an offset could move it across a day boundary. Before this, an unrecognized review date such as `next year` was stored and never compared as past, so the acceptance could stay closed forever. Model import, import draft commit, snapshot restore, and template apply apply the same check to a treatment `accept_expires_at` and reject the file before anything is written. A search hit for a risk now reads `accepted (expired …)` when the risk is accepted and its latest review date has passed, the wording the technical report uses, and the Findings Center Risks queue shows the same label instead of `accepted`; each Risks queue row now carries `accept_expires_at`, the review date on the latest treatment. Which risks are listed does not change, and a review date of today or later still reads `accepted`.

> **2.0.16** keeps candidate suppression expiry through import the way 2.0.15 did for rule exceptions. Model import, import draft commit, snapshot restore, and template apply now check a candidate `suppression_expires_at` the same way `POST /candidates/{id}/suppress` does: a `YYYY-MM-DD` date is kept as written, an RFC3339 timestamp is stored in UTC, and anything else is rejected with 400 before the model is changed. Before this, an imported copy could store an expiry the suppress API would refuse, which never expires and keeps the candidate suppressed, or an RFC3339 expiry with an offset, which the pending-review SQL compares as text and can read differently from the Rust check.

> **2.0.15** makes rule exception expiry read the same in search and survive import unchanged in meaning. A search hit for a rule exception now says whether the exception has expired: an exception with an expiry still ahead shows `expires …`, and an expired one stays findable but is marked `expired … (no longer skips the rule)`, the same wording and the same date rule as the Review tab, where a `YYYY-MM-DD` expiry stays active through that UTC day and an RFC3339 expiry is expired at or before now. Model import, import draft commit, snapshot restore, and template apply now check a rule exception `expires_at` the same way `POST` and `PATCH /rule-exceptions` do: a `YYYY-MM-DD` date is kept as written, an RFC3339 timestamp is stored in UTC, and anything else is rejected with 400 before the model is changed, so an imported copy cannot carry an expiry the API would refuse or compare differently.

> **2.0.14** makes rule exceptions editable and accepts the same expiry formats as suppressions. A rule exception `expires_at` now accepts a `YYYY-MM-DD` date (valid through that UTC day) as well as an RFC3339 timestamp, and the Review tab asks for either, so a date typed the way the suppression and acceptance expiry fields ask for it is no longer rejected. `PATCH /rule-exceptions/{id}` changes the reason or expiry of an active or expired exception in place, and the Review tab offers Edit exception, so extending or correcting an exception no longer means deleting it and recording it again, which left the rule unskipped in between. An omitted field keeps its stored value, and `expires_at` set to null or blank makes the exception never expire. Recording a second exception for a rule that still has an active one still returns 409. The Review tab marks an expired exception as no longer skipping the rule.

> **2.0.13** keeps review visibility aligned across the technical report, rule exceptions, and the Review tab. An accepted risk whose review date has passed is listed as `status=accepted (expired …)` in the technical report, matching the release gate and the elevated executive posture. Recording a rule exception after the previous one for that rule has expired renews the expired row instead of returning 409. The Review tab sets and shows `suppression_expires_at` for suppress and bulk suppress, so the 2.0.11 expiry behaviour is reachable without the API or an import. Re-running Analyze refreshes stored evidence and explanation on a candidate whose suppression has expired, so the reviewer sees the current architecture rather than the earlier suppress window.

> **2.0.12** makes the release decision wait for candidate review: a threat candidate at or above the policy's `fail_on_level` (high by default) that is still waiting for review blocks the release gate and the publish transition, and the executive report posture reads "Elevated — threat candidates await review" instead of "Acceptable pending remaining treatments". A candidate whose suppression has expired is pending review again, so it blocks too; rejected, accepted, and still-suppressed candidates do not. Candidates below the bar stay review work without blocking. Model exports carry candidates, so the file gate and a copy made by import judge them the same way, and a `pending_candidate` blocker in the workspace opens the candidate on the Review tab.

> **2.0.11** treats a candidate suppression as a decision with a shelf life, the way rule exceptions and risk acceptances already are: once `suppression_expires_at` has passed, the candidate is pending review again. It returns to the Findings Center Candidates queue, counts in dashboard `open_candidates`, shows as `candidate` on the model Review tab, appears in candidate search and in the technical report's candidate list, and can be accepted, rejected, or suppressed again. A suppression with no expiry, or one whose expiry is still ahead, stays suppressed. Suppression expiry accepts a `YYYY-MM-DD` date (valid through that day) or an RFC3339 timestamp, and rejects anything else. Model exports keep the suppression expiry, so an imported copy behaves the same.

> **2.0.10** keeps acceptance review dates through model export, import, and snapshot restore: exported treatment records carry `accept_expires_at`, and import writes it back, so a copy or a restored snapshot of an expired acceptance stays in the Findings Center Risks queue and keeps blocking the release gate. The release gate posture and the executive report now count expired accepted high/critical risks as open, and an expired acceptance of any level no longer leaves the posture reading "Acceptable pending remaining treatments" while the gate blocks release.

> **2.0.9** reads an acceptance review date from the latest treatment recorded for the risk. Accepting an expired risk again without a review date now clears the earlier expiry, so the risk leaves the Findings Center Risks queue, stops counting in dashboard `open_risks`, and no longer blocks the release gate, matching the treatment history that shows the renewal with no end date.

> **2.0.8** aligns organization work counts with the Risks inbox and release gate: an accepted risk whose review date has passed counts in dashboard `open_risks`, so the Projects work hint cannot hide an expired acceptance.

> **2.0.7** closes the accept/reject/false-positive decision loop the same way mitigate already did: when a risk reaches a closed status, its accepted-candidate twin finding and unfinished remediation (`open` or `in_progress`) resolve so the Findings Center and release gate are not left stranded on tracking rows. Moving a closed risk back to open work reopens those twins.

> **2.0.6** keeps unfinished findings and remediation (`open` and `in_progress`) in the Findings Center queues and organization work counts, matching the release gate's definition of open work. Marking a task or finding in progress no longer drops it from the to-do list.

> **2.0.5** connects acceptance review dates in the Risks inspector (treat and status paths), shows the date on treatment history, and returns expired acceptances to the Findings Center Risks queue so it matches the release gate.

> **2.0.4** closes the mitigate verification loop: a later failed or partial verification, or an unsettled control change, reopens an already mitigated risk; parking a risk as treatment_planned auto-closes when mitigate/lifecycle controls are already settled; security requirements cannot be marked verified via PATCH (verify endpoint + evidence only); and the Requirements UI links threats/controls, search, evidence, and pass/fail verification.

> **2.0.3** closes mitigate risks once every linked control is settled (verified or not applicable), whichever comes first, and re-checks after a control is marked not applicable, deleted, or linked. It also lets a template or an exported model be applied to more than one threat model by giving colliding architecture ids fresh ids. **2.0.2** connects remaining business flows on top of 2.0.0: Findings Center **Risks** queue (with Projects work-hint deep links), technical reports include reasoned **Attack paths**, Administration → Access loads the permissions catalog for custom roles, and Integrations dry-run can pick findings/remediation from the inbox.

# Threat Forge 2.0.0

## Goal
Ship the roadmap **v2** capabilities as working, tested product behavior: AI Agent assistance that wraps deterministic engines, code-to-threat-model drafts, advanced Attack View with attack-path reasoning, in-product collaborative editing, and Jira/GitLab integration connectors. AI must enhance evidence-driven engineering; it must never invent evidence or replace the rule/candidate/review chain.

## In scope for 2.0.0

### 1. Attack-path reasoning (deterministic)
- Build a directed graph from the model's architecture (elements + flows + trust boundaries).
- Enumerate entry-to-asset paths (external entities / internet-exposed processes → data stores / assets).
- Annotate each hop with inferred ATT&CK techniques from element/flow properties and existing taxonomy mappings.
- Expose `GET /api/v1/threat-models/{id}/attack-paths` and surface paths in the Attack View.
- Paths are suggestions for review, not automatic Threats. No path creates a Threat without human acceptance.

### 2. Advanced Attack View
- Keep the Enterprise coverage matrix and Navigator export.
- Add path-linked highlighting: selecting a path highlights its techniques and architecture elements.
- Show path summary (entry, hops, target, technique keys) beside the matrix.
- Frontend: Attack panel lists paths and links cells to path membership.

### 3. Code-to-threat-model assistance
- Extend import so OpenAPI 3.x, Dockerfile, and Kubernetes Deployment/Service YAML produce a **canonical architecture draft** (elements, flows, boundaries) plus structured issues.
- Drafts still go through import_draft → human commit. Nothing becomes a Threat without review.
- After commit, callers may run Analyze; the agent can propose that step, not skip it.
- Formats that need live SaaS credentials stay out of scope.

### 4. AI Agent (evidence-enhancing)
- In-product agent sessions on a threat model: `POST /api/v1/threat-models/{id}/agent/sessions`, message turn API.
- Built-in **local** tool loop (no external network): `validate`, `analyze_summary`, `attack_paths`, `code_draft_preview`, `coverage_summary`. Tools call existing engines and return citations (rule ids, element ids, path ids).
- Optional OpenAI-compatible provider settings (base URL + API key **reference**, never plaintext secret storage beyond the existing secrets pattern). Without a configured provider, local mode remains fully usable.
- Agent output is advisory: it may create import drafts or comments; it must not auto-accept candidates or fabricate Evidence rows.

### 5. Collaborative editing (in-product)
- Presence over SSE: who is viewing/editing a model, last activity, optional cursor/selection hint.
- `GET /api/v1/threat-models/{id}/collab/events` (SSE) + heartbeat `POST .../collab/presence`.
- Soft awareness alongside existing model lock; lock remains the write gate when architecture is locked.
- Activity comments remain the durable collaboration log. No external CRDT service required.

### 6. Jira / GitLab integrations
- Organization-level integration connectors: type (`jira` | `gitlab`), base URL, auth secret **reference**, project/key mapping, enabled flag.
- Capabilities implemented in-repo: create/update issue **dry-run** payloads from findings/remediation tasks; inbound webhook receiver that records delivery audit events; export of linkable issue stubs.
- Live create/update against a real Jira/GitLab tenant requires the operator to supply credentials at runtime and is documented as remaining operator setup — not required to call the version 2.0.0.

## Explicitly deferred (not required for 2.0.0)
| Item | Reason |
| --- | --- |
| OIDC | v1.x remainder; auth already has local + MFA. Orthogonal to v2 modeling features. |
| Further builtin rule depth | Continuous; 34-rule corpus already gated. |
| External format adapters beyond OpenAPI/Dockerfile/K8s | Broader adapters stay v1.x; 2.0.0 proves the code→model path with three formats. |
| S3 storage | Dropped in ADR-008. |
| Auto-accepting AI threats / invented evidence | Violates product principle. |
| Real-time CRDT co-editing of canvas geometry | Presence + lock + comments deliver collaboration without a new consistency model. |

## Release gate for labeling 2.0.0
1. Version `2.0.0` in `Cargo.toml` / lock / health or version endpoint if present.
2. Docs: this file + roadmap v2 marked delivered for the items above; `THREAT-FORGE-ENGINEERING-SPEC.md` regenerated.
3. Backend: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test` pass (machine permitting).
4. New behavior covered by unit/integration tests (paths, code import formats, agent local tools, presence, integration dry-run).
5. README research/AI-agent notice preserved.
6. No secrets, `.env`, or credentials committed.

## Non-negotiables (unchanged)
Tenant isolation on every tenant-owned query; CLI/HTTP share services; Evidence never invented; rules create candidates; humans accept Threats.

## Product surfaces (web UI)

2.0.0 is reachable from the product UI, not only the API:

- **ATT&CK** tab — coverage matrix and reasoned attack paths (path selection highlights techniques). Technical reports include a reasoned **Attack paths** section derived from the same engine (suggestions only — never auto-accepted threats).
- **Agent** tab — start/list sessions, send advisory messages, inspect tool results. Does not invent Evidence or accept candidates.
- **Activity** tab — comments plus live collaboration presence (heartbeat + SSE roster). Architecture lock remains the write gate; this is not CRDT co-editing. Peer edits refresh open model data.
- **Administration → Integrations** — list/create Jira/GitLab connectors (`secret_ref` only) and dry-run issue payloads from a finding or remediation.
- **Import** — file picker allows extensionless names such as `Dockerfile`; OpenAPI / Dockerfile / Kubernetes still go through import-draft → human commit.

