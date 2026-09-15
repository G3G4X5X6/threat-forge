pub mod expr;
pub mod report;
pub mod risk;
pub mod rule;
pub mod validation;

use crate::canonical::CanonicalModel;
use crate::domain::{CandidateHit, ValidationIssue};
use crate::engines::rule::RuleDef;

pub fn validate(model: &CanonicalModel) -> Vec<ValidationIssue> {
    validation::validate_model(model)
}

pub fn analyze(model: &CanonicalModel) -> Result<Vec<CandidateHit>, String> {
    rule::analyze_model(model, &rule::builtin_rules())
}

pub fn analyze_with_rules(
    model: &CanonicalModel,
    rules: &[RuleDef],
) -> Result<Vec<CandidateHit>, String> {
    rule::analyze_model(model, rules)
}
