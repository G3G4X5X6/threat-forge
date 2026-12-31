pub mod agent;
pub mod attack;
pub mod attack_path;
pub mod code_assist;
pub mod diagram;
pub mod expr;
pub mod gate;
pub mod import;
pub mod pdf;
pub mod report;
pub mod risk;
pub mod rule;
pub mod sarif;
pub mod sbom;
pub mod threat_dragon;
pub mod validation;

use crate::canonical::CanonicalModel;
use crate::domain::{CandidateHit, ValidationIssue};
use crate::engines::rule::RuleDef;

pub fn validate(model: &CanonicalModel) -> Vec<ValidationIssue> {
    validation::validate_model(model)
}

pub fn analyze(model: &CanonicalModel, profile: Option<&str>) -> Result<Vec<CandidateHit>, String> {
    rule::analyze_model(model, &rule::rules_for_profile(profile))
}

pub fn analyze_with_rules(
    model: &CanonicalModel,
    rules: &[RuleDef],
) -> Result<Vec<CandidateHit>, String> {
    rule::analyze_model(model, rules)
}
