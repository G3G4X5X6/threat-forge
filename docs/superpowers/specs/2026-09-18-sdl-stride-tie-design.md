# Design: SDL STRIDE Tampering / Information Disclosure / Elevation of Privilege

**Date:** 2026-09-18  
**Status:** Approved  
**Surface:** built-in YAML rules, `engines/rule.rs` pack loading, seed library/control copy, Next STRIDE prompts

## Goal

Give the default SDL kit (`core` + `stride`) built-in rules for the three STRIDE categories that today only live in Web/API/Cloud/Container packs. SDL Analyze and Next STRIDE must be able to produce evidence-backed Candidates for Tampering, Information Disclosure (public store), and Elevation of Privilege, using flags the canvas already exposes.

## Decisions (from brainstorming)

| Topic | Choice |
|-------|--------|
| How T/I/E enter the stride pack | Move the three existing rules; do not copy YAML |
| Rule ids | Rename to `stride.*` and rename files; `pack_of` stays “id prefix” plus the mesh exception |
| Old Candidates | No fingerprint migration; next Analyze inserts new fingerprints |
| Library / control identity | Keep `library_id` / `control_id`; generalize privileged copy so it is kit-agnostic |

## Non-goals

- New library items or controls
- Automatic rewrite of existing Candidate `rule_id` / fingerprint
- CSRF as Tampering (web CSRF stays spoofing)
- Changing match types or adding canvas flags
- Merging with core unencrypted-flow / boundary-crossing disclosure rules
- Analysis Policy, dashboard inbox, import draft/review
- Removing `cloud` / `container` from profile pack strings

## Rule identity

| New id | Former id | STRIDE | Match (unchanged) | Library | Control |
|--------|-----------|--------|-------------------|---------|---------|
| `stride.tampering-mass-assignment` | `api.mass-assignment` | tampering | `api_endpoint`, `process`, `service` with `internet_exposed` and `mass_assignment` | `mass-assignment` | `allowlist-mass-assignment` |
| `stride.disclosure-public-data-store` | `cloud.public-data-store` | information-disclosure | `data_store` with `public` | `public-data-store` | `private-data-store` |
| `stride.elevation-privileged-workload` | `container.privileged-workload` | elevation-of-privilege | `microservice`, `service`, `process` with `privileged` | `privileged-workload` | `non-privileged-workload` |

Files move with the ids (`rules/stride.tampering-mass-assignment.yaml`, etc.). YAML tags: `[stride, tampering]`, `[stride, disclosure]`, `[stride, elevation]`. Elevation rule `name` becomes `Privileged Workload` (drop Container). Conditions, severity, evidence templates, and recommendation control ids otherwise stay as they are.

`pack_of` is unchanged: mesh spoofing → `microservice`; otherwise first id segment. After rename these three load with the `stride` pack.

## Profile effects

SDL (`core`+`stride`) loads S/R/D as today plus T/I/E from the moved rules. Core unencrypted flow and unencrypted boundary crossing remain the other disclosure rules; they are not renamed or merged.

Because every other kit already includes `stride`, coverage expands once (not twice):

- Web/API starts matching public stores and privileged processes
- Cloud starts matching mass assignment
- Microservice starts matching public stores

Fingerprint is `rule_id|version|affected ids`. One rule per switch → one Candidate. Web/API Analyze of a public store must not also emit a retired `cloud.public-data-store` hit.

Profile pack version strings still list `cloud@1.0.0` and `container@1.0.0` even if those packs have no remaining builtin YAML. Org-published rules can still target those packs.

## Library and control copy

Seed keeps the same ids. `INSERT OR IGNORE` plus `UPDATE … WHERE library_id=? AND organization_id IS NULL` (same pattern as taxonomy refresh) so existing local rows pick up new names.

| Id | New name | New description |
|----|----------|-----------------|
| library `privileged-workload` | Privileged Workload | Process or workload running with extra authority. |
| control `non-privileged-workload` | Non-privileged Workload | Do not run processes or workloads with extra authority or host-level capability. |

`mass-assignment` and `public-data-store` (and their controls) keep current wording; it is already kit-agnostic.

## Data flow

1. `builtin_rules()` includes the three new YAML paths and drops the old files.
2. Analyze selects packs from model `profile` as today. SDL therefore evaluates the three `stride.*` rules.
3. Hits insert Candidates with the new `rule_id`. `ON CONFLICT(model_id, fingerprint)` still keys off the new fingerprint.
4. Accepted threats still instantiate from the same `library_id`.

## Error handling

- Parse/eval failures: existing rule-engine errors; no new HTTP codes.
- Former YAML paths are deleted; `include_str!` must not point at them (compile failure if missed).
- Stale Candidates with old `rule_id` remain `candidate` / accepted / rejected. They are not deleted, not rewritten, and do not fail Analyze.
- Missing flags default as today (`public` / `privileged` / `mass_assignment` false unless set).

## UI copy

Canvas flags stay. Next STRIDE prompts in `web/src/canvas/graph.ts`:

- Elevation of privilege: check the privileged flag (not “privileged containers”).
- Information disclosure: keep cleartext crossing flows; also mention a public store.

## Testing

TDD: fail existing id/path assertions, then rename.

Unit (`src/engines/rule.rs`):

- Positive: public store → I; privileged process → E; internet process with mass assignment → T. Hits carry `stride`, `library_id`, and control id.
- Negative: `public: false` / not privileged / not mass-assigned (or not internet-exposed) do not hit.
- `rules_for_profile("sdl")` contains the three new ids and not the former ids.
- Web/API profile contains public-store and privileged rules; Cloud contains mass-assignment.
- `analyze_with_rules` on a profile’s packs yields one hit per `library_id` for the same element.
- Existing `tie_rules_bind_matching_library_and_controls` and `privileged_container_matches` include the new file paths.

API (`tests/v1.rs`):

- SDL Analyze on a minimal model with the three flags set emits Candidates whose `rule_id` values are the three `stride.*` ids.
- Assertions that named `cloud.public-data-store` / `container.privileged-workload` / `api.mass-assignment` in profile membership switch to the new ids.

Frontend:

- `stridePrompt("elevation-of-privilege")` does not say container.
- `stridePrompt("information-disclosure")` mentions a public store.

No E2E. No fingerprint-migration test.

## Docs

- `docs/11-rule-engine.md`: STRIDE pack lists T/I/E moved rules; Cloud/Container/API no longer uniquely own those three. Note the extra kit coverage.
- `docs/07-frontend-design.md`: Next STRIDE / inspector flags already describe the switches; align EoP wording with process, not only containers.
- Engineering spec mirrors `docs/11` if it still says Cloud/Container/API bind those threats.

## Keyboard / UI copy

| Action | Where |
|--------|--------|
| Flag mass assignment / privileged / public store | Existing canvas inspector |
| Produce T/I/E candidates on SDL | Analyze (profile packs) |
| Walk uncovered STRIDE including T/I/E | Next STRIDE |
