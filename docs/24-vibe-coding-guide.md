# Vibe Coding Guide

## Feature loop
Requirement → domain impact → schema/API impact → implementation plan → code → tests → docs → review.

## Agent behavior
Never guess missing security semantics. Search the repository and docs first. Prefer existing abstractions. Do not create parallel domain models for the same concept.

## Definition of done
- Code implemented.
- Migration included if persistence changes.
- OpenAPI/client contract updated.
- JSON Schema/examples updated.
- Tests added.
- Rule tests added for rule changes.
- Security/tenant checks reviewed.
- Docs updated.
- Formatting/lint/typecheck/tests/build pass.

## Safe change order
Domain → migration → application service → API/OpenAPI → hand-maintained or generated client → UI → tests → docs.

## No shortcuts
Do not bypass repository authorization, disable audit, write directly to DB from handlers, hardcode tenant IDs, store secrets, or make rules directly mutate formal Threats.
