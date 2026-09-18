# Control Engine

## Control
Objective, description, implementation guidance, verification procedure, evidence requirements, owner, status, taxonomy mappings and references.

Statuses:
Not Implemented, Partially Implemented, Implemented, Verified, Not Applicable, Failed (`PATCH /controls/{id}`).

`GET /control-catalog` returns objective, implementation guidance, verification procedure, evidence requirements, and taxonomy so Workspace can show how to implement and what evidence to record. Verification (`POST /controls/{id}/verify`) records pass/partial/fail and maps to `verified` / `partially_implemented` / `failed`. Owner is free text.

Threat ↔ Control is many-to-many: `GET`/`POST /controls/{id}/threats` plus the optional `threat_id` on create/accept.
