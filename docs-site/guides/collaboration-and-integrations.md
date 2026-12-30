# Collaboration and integrations

## Presence, not co-editing

Collaboration in the product is presence on the Activity tab: who is viewing or editing, over SSE. The architecture lock still gates writes. This is not CRDT co-editing.

Presence uses a heartbeat and an SSE roster. Activity comments remain the durable collaboration log. Comments are notes on the model, not real-time collaborative editing.

## Local advisory AI Agent

The Agent tab can call the existing engines and cite rule, element, and path ids. It does not invent evidence, and it does not accept candidates.

The built-in local tool loop does not need an external network. Tools include validation, analysis summary, attack paths, code draft preview, and coverage summary. An optional OpenAI-compatible provider can be configured by the operator. Without a configured provider, local mode remains usable.

Agent output is advisory. It may create import drafts or comments. It must not auto-accept candidates or fabricate evidence.

## Jira and GitLab

Administration → Integrations holds Jira and GitLab connectors. Dry-run can pick findings or remediation from the inbox and build issue payloads. Creating or updating issues on a real Jira or GitLab tenant needs credentials supplied by the operator at runtime.

Connectors store a secret reference, not a plaintext secret in the connector record. An inbound webhook receiver records delivery audit events. Connectors do not synchronize issues with Jira or GitLab by themselves.
