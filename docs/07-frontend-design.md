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
- Nested boundary groups.
- Minimap.
- Auto-layout.
- Properties panel plus inline editing.
- Multi-select/bulk edit.
- Tool modes.
- Command Palette.
- Keyboard shortcuts.
- Threat overlay and risk heatmap.
- One-way flow creation wizard.
- Model lock/freeze with architecture lock independent of threat/risk/treatment edits.

## State
Server state: TanStack Query. UI state: Zustand. Avoid duplicating canonical server domain data in local stores.

## UX
Security-engineer-first, dense tables, keyboard navigation, filter/search everywhere, explainability panels and evidence-first detail views.
