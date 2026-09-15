-- v1 catalog: reusable templates and named model profiles.
CREATE TABLE IF NOT EXISTS model_templates (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    name TEXT NOT NULL,
    description TEXT,
    profile TEXT,
    architecture_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (organization_id, name)
);

CREATE INDEX IF NOT EXISTS idx_templates_org ON model_templates (organization_id);
