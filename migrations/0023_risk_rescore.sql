-- A risk can be scored again under a different method.
--
-- Switching an organization's default risk model used to leave its existing risks un-editable:
-- an override keeps the risk's own method, so a DREAD risk could not be overridden at all while
-- the organization scored with CVSS, and the only way forward was to record a second risk and
-- delete the first. `POST /risks/{id}/rescore` fixes that, but re-scoring overwrites
-- `calculated_*`, which the platform promises is immutable history.
--
-- These columns hold that history the first time a risk is re-scored: what it was scored with,
-- the breakdown, and the total. They are null until then, which is exactly what "never re-scored"
-- means — so an existing row needs no backfill, and `original_*` is not a copy of `calculated_*`.
ALTER TABLE risks ADD COLUMN original_scoring_method TEXT;
ALTER TABLE risks ADD COLUMN original_breakdown_json TEXT;
ALTER TABLE risks ADD COLUMN original_score INTEGER;
-- The latest re-score, so a reader can see when the current numbers were set and by whom.
ALTER TABLE risks ADD COLUMN rescored_by TEXT;
ALTER TABLE risks ADD COLUMN rescored_at TEXT;
