# Engines

## Threat engine

Model revision → validation → analysis run → rule context → rule evaluation → candidate fingerprint → candidate store → human review → threat.

Candidates are not blindly merged. A deterministic fingerprint identifies equivalent findings while rule sources and evidence remain traceable.

## Rule engine

YAML rules use the built-in expression language. Packs are selected by the modeling profile. See [Rules and analysis](../guides/rules-and-analysis.md).

## Risk engine

DREAD, CVSS v3.1, and Likelihood × Impact are selectable scoring methods. Bands are computed on read. See [Risks and controls](../guides/risks-and-controls.md).

## Control engine

Controls carry implementation guidance, verification procedure, and evidence requirements. Verification records pass, partial, or fail.

## Validation engine

Validation rules are independent from threat rules.

- **Error:** the model cannot safely be analyzed or published.
- **Warning:** suspicious or incomplete modeling.
- **Info:** improvement suggestion.

Examples include a dangling flow, a missing source or target, boundary inconsistency, a missing protocol, duplicate ids, and inventory references that do not match an architecture element or data record.

Validation runs before analysis and may also be run independently.

## Jobs

Analysis, import, export, report generation, validation, rule test, and plugin execution are job types. Progress is persisted and can be streamed through SSE.
