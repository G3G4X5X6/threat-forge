-- One pending architecture import draft per threat model. Parsers never mutate the formal model.
CREATE TABLE import_drafts (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    created_by TEXT NOT NULL,
    source_format TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    issues_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    UNIQUE (organization_id, model_id)
);

CREATE INDEX idx_import_drafts_model ON import_drafts (model_id, organization_id);
