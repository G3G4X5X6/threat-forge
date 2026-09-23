-- Security requirements: the link the modelling flow was missing.
--
-- The platform went from a formal threat straight to a control implementation, so "what must
-- the system do about this threat?" had no home: a control is an implementation choice, and a
-- remediation task is a work item. Neither is a testable statement a developer can build to and
-- a reviewer can verify. This table is that statement, and it carries the links the flow needs
-- to be traceable: the threat it answers, the control implementation that satisfies it, the
-- design elements it constrains, and how it was verified.
--
-- `code` is unique per model so a requirement can be cited (SR-001) in a ticket or a report.
-- Older models simply have no rows; restoring or importing a snapshot without the collection
-- leaves whatever is stored alone.
CREATE TABLE security_requirements (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    statement TEXT NOT NULL,
    rationale TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    priority TEXT NOT NULL DEFAULT 'medium',
    threat_id TEXT,
    control_implementation_id TEXT,
    element_ids_json TEXT NOT NULL DEFAULT '[]',
    verification_method TEXT,
    verification_procedure TEXT,
    verified_by TEXT,
    verified_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (model_id, code),
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (threat_id) REFERENCES threats (id) ON DELETE SET NULL,
    FOREIGN KEY (control_implementation_id) REFERENCES control_implementations (id) ON DELETE SET NULL
);

CREATE INDEX idx_requirements_model ON security_requirements (model_id, status);
