-- Model comments for async collaboration (not real-time co-editing).
CREATE TABLE model_comments (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    body TEXT NOT NULL,
    related_type TEXT,
    related_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_model_comments_model ON model_comments (model_id, created_at DESC);
CREATE INDEX idx_model_comments_org ON model_comments (organization_id);
