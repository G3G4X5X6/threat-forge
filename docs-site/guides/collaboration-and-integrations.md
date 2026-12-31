# Collaboration and integrations

Collaboration in Threat Forge is intentionally narrow: people can see who else is on a model, leave durable comments, and hand work to issue trackers. It does **not** turn the canvas into a shared CRDT editor.

## Presence, not co-editing

Collaboration in the product is presence on the Activity tab: who is viewing or editing, over SSE. The architecture lock still gates writes. This is not CRDT co-editing.

```mermaid
flowchart LR
  U1[User A] -->|heartbeat| SSE[SSE roster]
  U2[User B] -->|heartbeat| SSE
  SSE --> Act[Activity tab]
  Lock[Architecture lock] -->|gates writes| Arch[Canonical architecture]
  Comments[Activity comments] -->|durable notes| Model[Threat model]
```

Presence uses a heartbeat and an SSE roster. Activity comments remain the durable collaboration log. Comments are notes on the model, not real-time collaborative editing.

## Local advisory AI Agent

The Agent tab can call the existing engines and cite rule, element, and path ids. It does not invent evidence, and it does not accept candidates.

The built-in local tool loop does not need an external network. Tools include validation, analysis summary, attack paths, code draft preview, and coverage summary. An optional OpenAI-compatible provider can be configured by the operator. Without a configured provider, local mode remains usable.

!!! note
    Agent output is **advisory**. It may create import drafts or comments. It must not auto-accept candidates or fabricate evidence.

## Jira and GitLab

Administration → Integrations holds Jira and GitLab connectors.

| Mode | Behavior |
| --- | --- |
| Dry-run | Pick findings or remediation from the inbox and build issue payloads without calling a remote tenant. Always available. |
| Live create | Create a remote issue when the operator has supplied the credential for the connector `secret_ref` as environment variable `THREAT_FORGE_SECRET_<REF>`. The resulting issue link is stored as a **model reference** on the finding or remediation. |

Connectors store a `secret_ref`, not a plaintext secret in the connector record. The server resolves `THREAT_FORGE_SECRET_<REF>` at runtime and never logs the value. Without that credential, live create returns a clear validation error and dry-run remains.

!!! warning
    Live create opens an issue and stores its link. It is **not** continuous synchronization of status, comments, or fields between Threat Forge and Jira/GitLab.

An inbound webhook receiver records delivery audit events.
