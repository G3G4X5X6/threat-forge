ALTER TABLE findings ADD COLUMN fingerprint TEXT;
CREATE UNIQUE INDEX idx_findings_fingerprint
    ON findings (organization_id, model_id, fingerprint)
    WHERE fingerprint IS NOT NULL AND fingerprint != '';
