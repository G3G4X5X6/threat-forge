# Control Engine

## Control
Objective, description, implementation guidance, verification procedure, evidence requirements, owner, status, taxonomy mappings and references.

Statuses:
Not Implemented, Partially Implemented, Implemented, Verified, Not Applicable, Failed (`PATCH /controls/{id}`).

`GET /control-catalog` returns objective, implementation guidance, verification procedure, evidence requirements, and taxonomy so Workspace can show how to implement and what evidence to record. `GET /controls` lists implementations whose status is not `verified` or `not_applicable`, scoped like the findings inbox, and the dashboard counts them as `open_controls`. Verification (`POST /controls/{id}/verify`) records pass/partial/fail and maps to `verified` / `partially_implemented` / `failed`. `GET /controls/{id}/verifications` lists that history for anyone who can read the model. A `pass` is rejected when the catalog states evidence requirements and no evidence row is linked to that implementation (`related_type=control`). Partial and fail do not require that link. Owner is free text. Canonical export includes each verification under `security.verifications` and writes it back on import. Revision compare lists each verification by its notes, or by result when notes are blank.

Threat ↔ Control is many-to-many: `GET`/`POST /controls/{id}/threats` plus the optional `threat_id` on create/accept. Accepting `stride.disclosure-restricted-data` or `stride.disclosure-reachable-restricted-data` records `isolate-restricted-data`. Accepting `stride.tampering-unauthenticated-integrity` records `authenticate-high-integrity`.
