-- The release gate's policy belongs to the model, not to whoever is looking at it.
--
-- `GatePolicy` had defaults and a GET endpoint, so an organization's actual release bar lived in a
-- query string: a stricter-than-default bar could not be stored, the publish transition always
-- judged with the platform default, and a team that wanted to block on `medium` had to remember to
-- pass it every time. The policy is now stored on the model and is what both the gate endpoint and
-- the publish transition use.
--
-- Nullable, and `'{}'` means "the platform defaults": an existing model keeps exactly the
-- behaviour it had, and clearing the policy restores it.
ALTER TABLE threat_models ADD COLUMN gate_policy_json TEXT;
ALTER TABLE threat_models ADD COLUMN gate_policy_updated_at TEXT;
