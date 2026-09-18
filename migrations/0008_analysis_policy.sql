-- Per-model Analysis Policy: on_save / on_publish / schedule_hours.
ALTER TABLE threat_models ADD COLUMN analysis_policy_json TEXT NOT NULL DEFAULT '{"on_save":false,"on_publish":false,"schedule_hours":null}';
