# Frontend Design

## Stack
React + TypeScript + Vite; React Router; TanStack Query; Zustand; Radix UI; XYFlow/React Flow.

## Main areas
- Organization switcher
- Project Dashboard
- Threat Models
- Architecture Canvas
- Threat Review Queue
- Threat Management
- Risk Management
- Control Management
- Findings Center (`/findings`) lists pending Threat Candidates (deep link to the model Review tab via `?tab=candidates&selected=`), organization-wide findings, and open remediation. Candidate accept/reject/suppress stays on the model. Projects count hints link to `/findings#candidates`, `#findings`, and `#remediation`; open risks stay on the model.
- Remediation
- Libraries
- Rule Packs
- Analysis Runs (More → Runs) shows history plus the model's Analysis Policy: Analyze on save, Analyze on publish, and an optional 24h/168h schedule. Automatic Analyze uses the same packs as the Analyze button and does not wait in the browser.
- ATT&CK (More → ATT&CK) is a coverage matrix of Enterprise tactics/techniques. Candidate cells open Review; threat cells open Threats. Export Navigator downloads a layer 4.5 JSON. This is coverage, not attack-path reasoning.
- Reports tab generates technical or executive reports as Markdown or HTML (HTML preview + download, architecture inventory, **inline architecture SVG**, print CSS for PDF). Technical reports cite each control's status, owner, notes, catalog evidence requirements, and control-linked evidence. Administration can override organization report templates; native PDF remains deferred.
- Administration includes a Rule Packs catalog (filterable published versions), Rule Versions (draft + publish), a Taxonomy catalog (STRIDE/CWE/CAPEC/OWASP/NIST/ISO + Custom), an ATT&CK catalog card with STIX upload, Control Packs, report template overrides, and plugin capability listing.
- Audit
- Activity (`/models/:id` Activity tab) posts and lists model comments and merges model-scoped audit events for collaboration without real-time co-editing.

## Canvas
- Node/edge model is projected from domain state.
- Sheet nodes use DFD shapes by element type (entity rectangle, process capsule, app/service rounded rect, API with oxide bar, open-ended store, dotted queue). A kit-agnostic Text stamp (`type: text`) sits on the sheet as wrapping annotation copy — not a DFD component — and is listed first in Stamps for every kit. Default DFD stamp size is 180×72; text stamps default to 220×100; elements can be resized with corner handles when selected, and width/height persist with the architecture.
- Each DFD element exposes a full-side connection rail (hidden until hover/select, live in Connect mode). Text stamps have no rails and cannot start or complete data flows. Drag-connect attaches the flow to the exact point on the stamp edge under the pointer — not only the four midpoints — and stores that side+offset on the flow. After a connection, the sheet returns to Select with the new flow selected so you can slide its endpoints along the stamp edge. Selecting a flow shows draggable endpoints above the stamp rails; the attachment follows the pointer until release, then persists. The canvas fits the sheet once nodes are measured (including on refresh).
- Selected elements and trust boundaries show a clear ink outline; threat/issue badges sit outside the node body so they are not clipped.
- Custom flow edges show protocol labels; crossing flows use dashed strokes and oxide labels; threat/risk/issue marks still paint onto flows. Trust-boundary shells use `pointer-events: none` (with `!important` to beat XYFlow inline styles) so flows inside a zone stay clickable; protocol labels also select the flow. Selected flows show a ghost handle on each segment — drag to bend with a smooth cubic that follows the pointer; double-click the path to insert another point; drag a solid handle onto an endpoint to remove it. Waypoints snap on release and persist in flow `properties_json`. Selected flows can be removed with Delete or the inspector.
- Trust-boundary hit target is a ~12px hollow ring (plus the label and resizer) so interior components stay clickable; dragging a boundary still moves members with it.
- Positions snap to a 20px grid (background dots, React Flow `snapToGrid`, stamp/zone placement, and architecture persist).
- Left palette is grouped: Tools (Select/Connect/Pan), Kit (profile + packs), Stamps (shared Text plus kit glyphs), Sheet (Arrange, Next STRIDE, overlays). Unlocked stamp and zone buttons drag onto the sheet with a pointer gesture (not native HTML5 drag); release over the sheet places at the snapped pointer. Click-to-stamp and the pane context menu stay.
- Trust-boundary membership is inferred from geometry (element center inside a boundary) and persisted as first-class memberships. Saving the canvas does not drop canonical zones when they have not mounted in the graph yet.
- Directed flows are one-way; a flow is marked as crossing when source and target do not share the same boundaries.
- Nested boundary groups via parent_id of the smallest containing boundary.
- Properties panel for components, flows and trust boundaries, including rule inputs (exposure, authentication, encryption).
- Keyboard delete, resizable boundaries, and members that move with a dragged boundary.
- Threat overlay marks open candidates and accepted threats on affected components and flows.
- Risk heatmap overlay uses the highest final risk score on affected components.
- Inspector lists linked Threat, Scenario, Risk and Control records and jumps to those views. Those records can also focus their affected canvas subjects.
- STRIDE coverage on a selected component or flow is projected from open threats and candidates; empty categories stay visible as gaps.
- Next STRIDE walks processes and stores left-to-right, preferring subjects that still have uncovered categories (Shift+W).
- Review, Threats, Scenarios, Risks and Controls can focus affected components and flows on the canvas; Analyze stays on the canvas when already there. Workspace Analyze enqueues with `wait=false`, then completes via analysis-run SSE (job poll fallback) before refreshing Review.
- Validation issues paint onto the subject in the issue path.
- Select, connect, and pan tool modes; Shift-click or box-select; bulk delete and bulk rule flags.
- Cloud Cluster stamps nest inside the smallest VPC that can hold them; selected-zone stamps land inside that trust boundary; later stamps offset so they do not share the same origin.
- Modeling kits switch the stamp vocabulary: SDL, Web/API, Cloud (VPC/Cluster), and Services. The selected kit is stored as the threat model profile and restored when the canvas opens. SDL also stamps a line-shaped Trust boundary — a dashed divider that stretches with the node and bends with the same smooth cubic as data flows (double-click or drag a ghost handle to add a point; drag a bend onto an endpoint or double-click it to remove). The name is off the sheet by default; the inspector can show it on the line. Line boundaries do not wrap members; a flow is marked crossing when its path intersects the polyline.
- The palette lists the rule packs the current kit will run on Analyze (same mapping as the backend profile selector).
- Each kit states its modeling method on the palette (SDL walks STRIDE per process; Web/API flags exposure, authentication, authorization, CSRF, and cookies; Cloud places workloads, stores, and queues in VPC/Cluster and flags encryption at rest, public data, privileged pods, and host network; Services flags unauthenticated mesh calls and missing mTLS). The kit pack list includes `attack` so it matches Analyze.
- Review shows candidate evidence plus an explanation of evaluated rule conditions and the recorded rule pack version. Pending rows can be assigned, re-severitied, and bulk accepted/rejected/suppressed; reject and suppress still require a reason.
- Risks inspector records treatment strategy/notes (including **reject**) and scored overrides with required reasons; it also advances documented lifecycle status (`open` / `in_review` / `treatment_planned` / `mitigated` / `verified` / `accepted` / `false_positive` / `rejected` / `deferred`) and shows treatment history. Controls inspector records implementation status/owner, additional threat links, catalog objective/guidance/verification/evidence requirements, and pass/partial/fail verification with notes.
- Remediation inspector updates status (`open` / `in_progress` / `done` / `cancelled`), assignee, and due date.
- Findings inspector updates lifecycle status (`open` / `in_progress` / `resolved` / `accepted_risk` / `closed`). Workspace Findings can **Import SARIF**; Findings Center shows `source` (`accepted_candidate` vs `sarif`).
- Threats inspector updates lifecycle status (`open` / `in_progress` / `mitigated` / `accepted` / `closed`); mitigated and accepted leave STRIDE gap coverage like closed.
- Internet-facing processes expose audit logging, rate limiting, privileged workload, host network, mass assignment, and authorization as rule inputs. Applications also expose CSRF protection and Secure cookies (default on). API endpoints expose authorization (default on) and mass assignment. Microservices expose privileged, host network, and mTLS (default on). Data stores expose public reachability and encryption at rest. Queues expose internet reachability and authentication. Analyze treats a store, workload, or queue with empty trust-zone membership as outside the zone.
- Arrange lays a DFD left-to-right and wraps trust boundaries around members; nested zones keep a parent ring around their children instead of stacking the same box. Text stamps stay where they were placed.
- Connecting two components drafts a one-way flow (HTTPS, SQL, AMQP, or gRPC from component types) and opens it in the inspector. In Connect mode, click a source then a target. Unauthenticated service-to-service gRPC is a spoofing candidate.
- Minimap for orientation on larger diagrams.
- Keyboard: V select, C connect, H pan, Shift+A arrange, Shift+W next STRIDE, Escape deselect, Delete. Mod+Z / Mod+Y undo and redo the last architecture persist in this canvas session. Mod+C copies the selection; Mod+V pastes a clone offset by one grid cell. Bare C/V stay Connect/Select.
- Right-click empty sheet opens a context menu: add the shared Text stamp, current-kit stamps, or zones at the snapped cursor (top-left), or Delete selection / Arrange / Next STRIDE / Export SVG. Add and Delete are disabled while locked; Arrange, Next STRIDE, and Export SVG remain available. Export SVG downloads the canonical architecture diagram (`GET /threat-models/{id}/diagram?format=svg`), not a screenshot of the editor.
- Command Palette lists Undo, Redo, and Paste for the open canvas (same rules as the shortcuts). Workspace commands include Download diagram SVG and Download diagram PNG.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.
- Workspace Export downloads the canonical architecture as YAML; Import uploads YAML/JSON, Markdown (fenced canonical), or HTML (`<pre>`/`<code>`) into a pending draft (disabled while locked). PDF files are rejected as deferred. A review strip shows the diff and issues; Commit architecture writes the live model, Discard draft drops it. Command Palette mirrors both actions and adds diagram SVG/PNG download (`GET /threat-models/{id}/diagram`). Locked models can still download the diagram. Load example still commits the sample in one step.
- Evidence tab lists model evidence and creates note/URL/file citations optionally linked to a threat or control. File uploads use local attachment storage (`storage_ref`) with download. Inspectors can still add notes on a selected record.
- Projects page can manage project membership role overrides (grant/revoke) so organization-scoped roles can be elevated only within a project.
- Assets and Data object rows can be removed from the inventory (tenant-scoped delete).
- Assets can be linked to architecture elements (`properties_json.element_ids`); invalid element IDs are rejected. Linked assets can focus those subjects on the canvas.
- Data objects can likewise link to architecture elements and jump to the canvas.
- Controls can be added from the catalog (Controls tab or Libraries → Add to model), optionally linked to a threat, then verified.
- Threat library items can be added to the open model (Libraries → Add to model), creating a formal threat plus scenario, risk, finding, remediation, and evidence (`generated_by=library`). The Libraries tab filters by the model's project (global + org + project), shows scope, can create project-scoped items, and optionally passes `affected_element_ids`. Library and control catalog rows show taxonomy mappings; control catalog rows also show evidence requirements. Threats inspector can edit mappings against the shared catalog.
- Revisions (More → Revisions) compares two snapshots. The diff lists architecture plus domain summaries for threats, risks, candidates, controls, findings, and remediation, and can open the matching workspace tab.
- Workspace tabs keep Canvas through Remediation in the tablist. Runs, Revisions, Assets, Evidence, Libraries, Reports, Activity, and Audit sit in a More menu; the trigger shows the open overflow view.
- Workspace toolstrip keeps a compact Template menu (from `GET /templates`); choosing an item applies it. Command Palette lists each template the same way.
- Scenarios can be edited in the Scenarios inspector (title, actor, description) via `PATCH /scenarios/{id}`.
- Findings can open an additional remediation task beyond the one created on accept.
- Planned: additional stamp vocabularies.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views. Account menu supports change password, local email verification, and sign-out-all; the login page includes password reset (local one-time token).
