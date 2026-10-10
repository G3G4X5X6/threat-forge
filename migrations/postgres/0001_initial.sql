-- Threat Forge v1 / MVP schema.
CREATE TABLE organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    failed_login_count BIGINT NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    UNIQUE (organization_id, email)
);

CREATE INDEX idx_users_org ON users (organization_id);
CREATE INDEX idx_users_email ON users (email);

CREATE TABLE roles (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    name TEXT NOT NULL,
    description TEXT,
    is_system BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TEXT NOT NULL,
    UNIQUE (organization_id, name)
);

CREATE TABLE permissions (
    id TEXT PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    description TEXT
);

CREATE TABLE role_permissions (
    role_id TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions (id) ON DELETE CASCADE
);

CREATE TABLE teams (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    UNIQUE (organization_id, name)
);

CREATE TABLE team_members (
    team_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    PRIMARY KEY (team_id, user_id),
    FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles (id)
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX idx_sessions_user ON sessions (user_id);

CREATE TABLE api_tokens (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    expires_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users (id)
);

CREATE INDEX idx_projects_org ON projects (organization_id);

CREATE TABLE project_members (
    project_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    PRIMARY KEY (project_id, user_id),
    FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles (id)
);

CREATE TABLE threat_models (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    environment TEXT,
    status TEXT NOT NULL DEFAULT 'draft',
    architecture_locked BOOLEAN NOT NULL DEFAULT FALSE,
    tags_json TEXT NOT NULL DEFAULT '[]',
    profile TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users (id)
);

CREATE INDEX idx_models_org ON threat_models (organization_id);
CREATE INDEX idx_models_project ON threat_models (project_id);

CREATE TABLE threat_model_members (
    model_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    PRIMARY KEY (model_id, user_id),
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles (id)
);

CREATE TABLE model_revisions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    revision_number BIGINT NOT NULL,
    summary TEXT,
    snapshot_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    UNIQUE (model_id, revision_number)
);

CREATE TABLE model_snapshots (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (revision_id) REFERENCES model_revisions (id)
);

CREATE TABLE architecture_elements (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    "type" TEXT NOT NULL,
    subtype TEXT,
    name TEXT NOT NULL,
    description TEXT,
    position_x DOUBLE PRECISION NOT NULL DEFAULT 0,
    position_y DOUBLE PRECISION NOT NULL DEFAULT 0,
    width DOUBLE PRECISION NOT NULL DEFAULT 180,
    height DOUBLE PRECISION NOT NULL DEFAULT 72,
    tags_json TEXT NOT NULL DEFAULT '[]',
    properties_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE INDEX idx_elements_model ON architecture_elements (model_id);

CREATE TABLE trust_boundaries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    name TEXT NOT NULL,
    parent_id TEXT,
    position_x DOUBLE PRECISION NOT NULL DEFAULT 40,
    position_y DOUBLE PRECISION NOT NULL DEFAULT 40,
    width DOUBLE PRECISION NOT NULL DEFAULT 480,
    height DOUBLE PRECISION NOT NULL DEFAULT 280,
    properties_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (parent_id) REFERENCES trust_boundaries (id) ON DELETE SET NULL
);

CREATE TABLE boundary_memberships (
    boundary_id TEXT NOT NULL,
    element_id TEXT NOT NULL,
    PRIMARY KEY (boundary_id, element_id),
    FOREIGN KEY (boundary_id) REFERENCES trust_boundaries (id) ON DELETE CASCADE,
    FOREIGN KEY (element_id) REFERENCES architecture_elements (id) ON DELETE CASCADE
);

CREATE TABLE data_flows (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    name TEXT,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    protocol TEXT,
    authentication_json TEXT NOT NULL DEFAULT '{}',
    encryption_json TEXT NOT NULL DEFAULT '{}',
    data_ids_json TEXT NOT NULL DEFAULT '[]',
    crosses_trust_boundary BOOLEAN NOT NULL DEFAULT FALSE,
    properties_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (source_id) REFERENCES architecture_elements (id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES architecture_elements (id) ON DELETE CASCADE
);

CREATE INDEX idx_flows_model ON data_flows (model_id);

CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    classification TEXT,
    properties_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE data_objects (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    name TEXT NOT NULL,
    classification TEXT,
    sensitivity TEXT,
    properties_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE relationships (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    properties_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE taxonomy_items (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    scheme TEXT NOT NULL,
    key TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    UNIQUE (scheme, key)
);

CREATE TABLE threat_library_items (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    project_id TEXT,
    library_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    severity TEXT,
    stride TEXT,
    taxonomy_json TEXT NOT NULL DEFAULT '[]',
    UNIQUE (organization_id, project_id, library_id)
);

CREATE TABLE control_packs (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    pack_id TEXT NOT NULL,
    version TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'published',
    immutable BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT NOT NULL,
    UNIQUE (organization_id, pack_id, version)
);

CREATE TABLE controls (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    pack_id TEXT,
    control_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    objective TEXT,
    implementation_guidance TEXT,
    verification_procedure TEXT,
    taxonomy_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE rule_packs (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    pack_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'published',
    immutable BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT NOT NULL,
    UNIQUE (organization_id, pack_id, version)
);

CREATE TABLE rule_versions (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    pack_id TEXT,
    rule_id TEXT NOT NULL,
    version TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'published',
    yaml_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (pack_id, rule_id, version)
);

CREATE TABLE risk_models (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TEXT NOT NULL
);

CREATE TABLE analysis_runs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    revision_id TEXT,
    job_id TEXT,
    status TEXT NOT NULL,
    trigger TEXT NOT NULL,
    rule_pack_version TEXT,
    risk_model_version TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE INDEX idx_analysis_model ON analysis_runs (model_id, created_at);

CREATE TABLE analysis_results (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    analysis_run_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs (id) ON DELETE CASCADE
);

CREATE TABLE threat_candidates (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    analysis_run_id TEXT,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    rule_pack_version TEXT,
    library_id TEXT,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'candidate',
    severity TEXT NOT NULL,
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.8,
    generated_by TEXT NOT NULL DEFAULT 'rule_engine',
    affected_element_ids_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    explanation_json TEXT NOT NULL DEFAULT '{}',
    suppression_reason TEXT,
    suppression_expires_at TEXT,
    reviewed_by TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    UNIQUE (model_id, fingerprint)
);

CREATE INDEX idx_candidates_model_status ON threat_candidates (model_id, status);

CREATE TABLE threats (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    candidate_id TEXT,
    library_id TEXT,
    title TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    severity TEXT NOT NULL,
    stride TEXT,
    generated_by TEXT,
    confidence DOUBLE PRECISION,
    affected_element_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (candidate_id) REFERENCES threat_candidates (id)
);

CREATE INDEX idx_threats_model ON threats (model_id);

CREATE TABLE threat_scenarios (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    threat_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    actor TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (threat_id) REFERENCES threats (id) ON DELETE CASCADE
);

-- Risk scoring supports three methods (DREAD, CVSS v3.1, Likelihood x Impact). A risk records
-- which method scored it, plus the breakdown that method's score came from: five DREAD factors, the
-- eight CVSS base metrics, or the two matrix axes. The breakdown is the audit history, so the score
-- can always be re-derived from it, and a later re-pointing at another model re-labels the band
-- without changing what the numbers mean.
CREATE TABLE risks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    threat_id TEXT,
    scenario_id TEXT,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    scoring_method TEXT NOT NULL DEFAULT 'dread',
    calculated_breakdown_json TEXT NOT NULL,
    calculated_score BIGINT NOT NULL,
    override_breakdown_json TEXT,
    override_score BIGINT,
    final_score BIGINT NOT NULL,
    override_reason TEXT,
    overridden_by TEXT,
    overridden_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE,
    FOREIGN KEY (threat_id) REFERENCES threats (id),
    FOREIGN KEY (scenario_id) REFERENCES threat_scenarios (id)
);

CREATE INDEX idx_risks_model ON risks (model_id, status, final_score);

CREATE TABLE risk_treatments (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    risk_id TEXT NOT NULL,
    strategy TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    notes TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (risk_id) REFERENCES risks (id) ON DELETE CASCADE
);

CREATE TABLE control_implementations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    threat_id TEXT,
    status TEXT NOT NULL DEFAULT 'not_implemented',
    owner TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE threat_controls (
    threat_id TEXT NOT NULL,
    control_implementation_id TEXT NOT NULL,
    PRIMARY KEY (threat_id, control_implementation_id),
    FOREIGN KEY (threat_id) REFERENCES threats (id) ON DELETE CASCADE,
    FOREIGN KEY (control_implementation_id) REFERENCES control_implementations (id) ON DELETE CASCADE
);

CREATE TABLE verifications (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    implementation_id TEXT NOT NULL,
    result TEXT NOT NULL,
    procedure TEXT,
    notes TEXT,
    actor_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (implementation_id) REFERENCES control_implementations (id) ON DELETE CASCADE
);

CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT,
    url TEXT,
    storage_ref TEXT,
    related_type TEXT,
    related_id TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    threat_id TEXT,
    risk_id TEXT,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE remediation_tasks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    assignee TEXT,
    due_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE
);

CREATE TABLE references_table (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    related_type TEXT NOT NULL,
    related_id TEXT NOT NULL,
    url TEXT,
    title TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE rule_exceptions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    expires_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    "type" TEXT NOT NULL,
    status TEXT NOT NULL,
    priority BIGINT NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    progress BIGINT NOT NULL DEFAULT 0,
    result_json TEXT,
    worker_id TEXT,
    attempts BIGINT NOT NULL DEFAULT 0,
    max_attempts BIGINT NOT NULL DEFAULT 3,
    available_at TEXT NOT NULL,
    lease_until TEXT,
    error TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_jobs_claim ON jobs (status, available_at, priority);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT,
    actor_id TEXT,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    action TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    request_id TEXT,
    before_json TEXT,
    after_json TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX idx_audit_org_time ON audit_events (organization_id, created_at);

CREATE TABLE reports (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    job_id TEXT,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    revision_id TEXT,
    analysis_run_id TEXT,
    format TEXT NOT NULL DEFAULT 'markdown',
    body TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    FOREIGN KEY (model_id) REFERENCES threat_models (id) ON DELETE CASCADE
);

CREATE TABLE integrations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    config_ref TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE TABLE storage_objects (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    path TEXT NOT NULL,
    content_type TEXT,
    size_bytes BIGINT,
    checksum TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);
