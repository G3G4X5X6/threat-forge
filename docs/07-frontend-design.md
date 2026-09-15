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
- Findings Center
- Remediation
- Libraries
- Rule Packs
- Analysis Runs
- Reports
- Administration
- Audit

## Canvas
- Node/edge model is projected from domain state.
- Trust-boundary membership is inferred from geometry (element center inside a boundary) and persisted as first-class memberships.
- Directed flows are one-way; a flow is marked as crossing when source and target do not share the same boundaries.
- Nested boundary groups via parent_id of the smallest containing boundary.
- Properties panel for components, flows and trust boundaries, including rule inputs (exposure, authentication, encryption).
- Keyboard delete, resizable boundaries, and members that move with a dragged boundary.
- Threat overlay marks open candidates and accepted threats on affected elements.
- Risk heatmap overlay uses the highest final risk score on affected components.
- Inspector lists linked Threat, Scenario, Risk and Control records and jumps to those views.
- Review and Threats can focus affected components on the canvas; Analyze stays on the canvas when already there.
- Validation issues paint onto the subject in the issue path.
- Select and connect tool modes; Shift-click or box-select; bulk delete and bulk rule flags.
- Modeling kits switch the stamp vocabulary: SDL, Web/API, Cloud (VPC/Cluster), and Services.
- Arrange lays a DFD left-to-right and wraps trust boundaries around members.
- Connecting two components drafts a one-way flow (HTTPS, SQL, AMQP, or gRPC from component types) and opens it in the inspector.
- Minimap for orientation on larger diagrams.
- Keyboard: V select, C connect, Shift+A arrange, Escape deselect, Delete.
- Command Palette.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.
- Planned: additional stamp/tool modes.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views.
