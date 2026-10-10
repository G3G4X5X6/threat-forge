-- ATT&CK catalog metadata, taxonomy fields, and candidate mappings.
ALTER TABLE taxonomy_items ADD COLUMN item_kind TEXT;
ALTER TABLE taxonomy_items ADD COLUMN parent_key TEXT;
ALTER TABLE taxonomy_items ADD COLUMN short_name TEXT;
ALTER TABLE taxonomy_items ADD COLUMN tactics_json TEXT;
ALTER TABLE taxonomy_items ADD COLUMN revoked BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE threat_candidates ADD COLUMN taxonomy_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE attack_catalog (
    id TEXT PRIMARY KEY,
    spec_version TEXT NOT NULL,
    domain TEXT NOT NULL,
    source TEXT NOT NULL,
    tactic_count BIGINT NOT NULL,
    technique_count BIGINT NOT NULL,
    imported_at TEXT NOT NULL,
    imported_by TEXT,
    source_sha256 TEXT NOT NULL
);
