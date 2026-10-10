-- Approval is a decision, not just a status string.
--
-- `transition_model` wrote `status='approved'` plus a generic audit row, so the approval existed
-- only as something a reader could infer from the audit log: `threat_models` carried no approver
-- and no timestamp, and the transition needed only `model.write`, which every project member has.
-- That let whoever drafted a model approve and publish it themselves.
--
-- Nullable so an existing row simply has no recorded approval. A model approved before this
-- column existed keeps its status and shows no approver, which is honest about what is known.
ALTER TABLE threat_models ADD COLUMN approved_by TEXT;
ALTER TABLE threat_models ADD COLUMN approved_at TEXT;
