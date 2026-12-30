# Architecture modeling

The canonical model is the source of truth. The architecture canvas is a projection of that model, never the source of truth.

## Elements

Architecture elements include External Entity, Process, Service, Microservice, Application, Data Store, Queue, API Endpoint, Asset, and Data.

A text annotation can display a name on the canvas. Text elements are not data-flow or STRIDE subjects.

Security-relevant inputs live on the element, including whether it is internet exposed, whether authentication or authorization is required, encryption, and similar recorded flags. A control that a well-built interface is expected to have defaults to present, so its rule fires only when the modeler records the control as missing. A risk indicator defaults to absent, so nothing is inferred from a blank field.

## Data flows

Data flows are always directed. Bidirectional communication is represented by two flows. A flow can record protocol, authentication, encryption, data references, and whether it crosses a trust boundary.

Classification and confidentiality, integrity, and availability can be stored on flow properties. Analyze uses those values, and uses the data carried on the flow, when evaluating disclosure and related rules.

## Trust boundaries

Trust boundaries can nest. Membership is many-to-many. Boundary consistency is checked by validation, including a missing parent, a missing member, an unknown boundary, and a boundary cycle.

## Inventory

Assets and data objects are inventory on the model. An asset class is one of `data`, `service`, `credential`, `privilege`, `key`, `infrastructure`, or `third_party`. Confidentiality, integrity, and availability are `low`, `medium`, or `high`.

Rules can ask what a component holds. For example, a credential or key held by a component, or restricted data linked to it or carried on a flow that reaches it, can be part of the evaluation context.

## Revisions and lock

Architecture saves, named snapshots, and candidate reviews write a revision of the workspace. Compare diffs two revisions and ignores layout-only position or size changes. Restore writes the captured security records, architecture lock, and lifecycle status back when the revision includes them.

The architecture lock gates writes. A locked model can be restored by a caller who holds `model.lock`.

## Diagrams

`GET /api/v1/threat-models/{id}/diagram?format=svg|png` renders a DFD from the current canonical architecture. It is not a canvas screenshot, and it does not overlay threats or risks.
