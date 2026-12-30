# Domain model

Core entities include Organization, User, Team, Role, Permission, Project, Threat Model, Revision, Snapshot, Architecture Element, Data Flow, Trust Boundary, Asset, Data, Threat Candidate, Threat, Threat Scenario, Risk, Risk Treatment, Control, Control Implementation, Verification, Evidence, Finding, Remediation Task, Reference, Taxonomy Item, Rule, Rule Pack, Rule Version, Threat Library Item, Control Pack, Risk Model, Analysis Run, Job, Audit Event, and API Token.

## Threat model

A threat model has a lifecycle status and an optional kit profile: `sdl`, `web-api`, `cloud`, or `microservice`. Approval records who approved the model and when.

## Architecture

An architecture element has an id, type, name, description, position, dimensions, tags, and properties. Data flows are directed. Trust boundaries support nesting and membership.

## Threats, scenarios, and risks

A threat may have many scenarios. A scenario can have multiple risks. Threat, scenario, risk, control, evidence, and finding are independent records.

A finding can back a remediation task.

## Comments and references

A model comment is an async note. It can point at a record that already exists on the model. A reference cites an `http(s)` URL on a record that already exists on that model.

## Tenant ownership

Tenant-owned records contain an organization id. Repositories require tenant context.
