ALTER TABLE references_table ADD COLUMN model_id TEXT;
ALTER TABLE references_table ADD COLUMN created_by TEXT;
CREATE INDEX IF NOT EXISTS idx_references_model ON references_table (model_id, organization_id);
