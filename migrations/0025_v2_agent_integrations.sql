-- Threat Forge 2.0.0: agent sessions, integration connectors, webhook deliveries.
-- Collaborative presence is in-memory (SSE) and needs no table.

CREATE TABLE IF NOT EXISTS agent_sessions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  model_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'local',
  title TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_messages (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  tool_results_json TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_model
  ON agent_sessions (organization_id, model_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_agent_messages_session
  ON agent_messages (organization_id, session_id, created_at);

CREATE TABLE IF NOT EXISTS integration_connectors (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  project_key TEXT,
  secret_ref TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  config_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_integration_connectors_org
  ON integration_connectors (organization_id, kind);

CREATE TABLE IF NOT EXISTS integration_webhook_events (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  connector_id TEXT,
  kind TEXT NOT NULL,
  headers_json TEXT NOT NULL DEFAULT '{}',
  body_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'received',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_integration_webhook_org
  ON integration_webhook_events (organization_id, created_at);
