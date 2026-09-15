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
- Command Palette.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.
- Planned: minimap, auto-layout, multi-select/bulk edit, tool modes, additional keyboard shortcuts, one-way flow creation wizard.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views.
