-- Assets and data objects get a class and a CIA expectation, the inputs the modelling flow's
-- asset-identification step is built on: data, service, credential, privilege, key,
-- infrastructure, third-party. A credential is not merely readable data, it is a key, and a
-- privilege is not a credential -- `docs/03` names them separately for exactly that reason, and
-- the model could not express either. CIA was first-class only on data flows.
--
-- `updated_at` comes along because both tables only had `created_at`, so an edit to an existing
-- row had no way to be dated. The columns are nullable: an existing row simply has no class yet,
-- and `classification` / `sensitivity` keep their meaning alongside the new axes.
ALTER TABLE assets ADD COLUMN asset_class TEXT;
ALTER TABLE assets ADD COLUMN confidentiality TEXT;
ALTER TABLE assets ADD COLUMN integrity TEXT;
ALTER TABLE assets ADD COLUMN availability TEXT;
ALTER TABLE assets ADD COLUMN updated_at TEXT;

ALTER TABLE data_objects ADD COLUMN asset_class TEXT;
ALTER TABLE data_objects ADD COLUMN confidentiality TEXT;
ALTER TABLE data_objects ADD COLUMN integrity TEXT;
ALTER TABLE data_objects ADD COLUMN availability TEXT;
ALTER TABLE data_objects ADD COLUMN updated_at TEXT;

-- Existing rows predate the column, so the edit timestamp starts at their creation time.
UPDATE assets SET updated_at = created_at WHERE updated_at IS NULL;
UPDATE data_objects SET updated_at = created_at WHERE updated_at IS NULL;
