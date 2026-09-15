# Risk Engine

## Default
5×5 Likelihood × Impact.

## Extensibility
Multiple risk models are supported. v1 provides default 5×5 plus configurable model definitions.

## Risk record
calculated_likelihood
calculated_impact
calculated_score
override_likelihood
override_impact
override_score
final_score
override_reason
overridden_by
overridden_at

Original calculated values are immutable history.

## Treatment
Mitigate, Accept, Avoid, Transfer, Reject; lifecycle includes Open, In Review, Treatment Planned, Mitigated, Verified, Accepted, False Positive, Rejected and Deferred.

## Matrix
Interactive 5×5 UI with live calculated/final score.
