-- Organization retention policy for routine operational data.
CREATE TABLE organization_settings (
    organization_id TEXT PRIMARY KEY,
    audit_routine_days BIGINT NOT NULL DEFAULT 365,
    reports_days BIGINT NOT NULL DEFAULT 365,
    jobs_days BIGINT NOT NULL DEFAULT 90,
    analysis_runs_days BIGINT NOT NULL DEFAULT 365,
    updated_by TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);
