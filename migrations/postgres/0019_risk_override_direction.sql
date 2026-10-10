-- Risk overrides get a direction, and an accepted risk gets a review date.
--
-- `override_direction` records whether an override raised (`up`) or lowered (`down`) the score.
-- A downgrade is the one override a reviewer has to be able to spot, and the previous schema
-- could not express it: `override_score` next to `calculated_score` looks the same whether the
-- analyst escalated a risk or quietly talked one down. Stored rather than derived so the
-- downgrade rule (a reason is required) is a fact about the record, not a re-computation.
ALTER TABLE risks ADD COLUMN override_direction TEXT;

-- An accepted risk is a decision with a shelf life. Candidate suppression and rule exceptions
-- already carry `expires_at`; risk acceptance carried nothing, so an accepted risk stayed
-- accepted forever with no re-review date. Nullable: an acceptance that never expires is a
-- deliberate choice, and every existing row keeps that meaning.
ALTER TABLE risk_treatments ADD COLUMN accept_expires_at TEXT;
