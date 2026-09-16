-- Formal threats carry their own taxonomy mappings (copied from library or edited).
ALTER TABLE threats ADD COLUMN taxonomy_json TEXT NOT NULL DEFAULT '[]';
