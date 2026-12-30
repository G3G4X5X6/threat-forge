# Findings and release gate

## Findings Center

Findings Center is one queue per page:

- **Candidates** lists pending threat candidates, including the assignee recorded on review.
- **Controls** lists implementations that are not verified or not applicable.
- **Risks** lists risks still awaiting closure, including expired acceptances.
- **Findings** lists organization-wide findings and defaults to unfinished work (`open` and `in_progress`).
- **Remediation** lists unfinished remediation (`open` and `in_progress`).

Findings and remediation marked `in_progress` stay in these queues and in organization work counts, matching the release gate.

Each row deep-links to the matching model tab. Candidate accept, reject, and suppress stay on the model.

## Release gate

The release gate answers whether a model may be published. The policy is stored on the model, so the bar belongs to the model rather than to whoever is looking at it.

Default policy:

- `fail_on_level`: `high`. The lowest risk band that blocks.
- `fail_on_finding_severity`: `high`.
- `require_controls_verified`: off.
- `fail_on_expired_acceptance`: on.

The band is the primary control, because DREAD, CVSS, and Likelihood × Impact do not share a numeric scale.

Blockers include an open risk whose band reaches the threshold, an open or in-progress finding at or above the finding threshold, an unverified control when that requirement is on, and an accepted risk whose review date has passed.

A threat candidate at or above the policy's `fail_on_level` that is still waiting for review blocks the release gate and the publish transition. A candidate whose suppression has expired is pending review again, so it blocks too. Rejected, accepted, and still-suppressed candidates do not.

`GET /threat-models/{id}/release-gate` returns the decision, posture, counts, policy, and blockers. Publishing runs the same stored policy after validation and refuses the transition with the blockers named.

`threat-forge gate --model model.yaml` answers the same question for a canonical model file. Exit `0` means allowed, `1` blocked, `2` validation error, and `3` runtime error.
