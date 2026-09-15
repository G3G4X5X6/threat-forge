use minijinja::{context, Environment};

use crate::canonical::CanonicalModel;
use crate::domain::{ControlImplementation, Finding, Risk, Threat, ThreatCandidate};
use crate::error::{AppError, AppResult};

const EXECUTIVE: &str = include_str!("../../templates/report-executive.md");
const TECHNICAL: &str = include_str!("../../templates/report-technical.md");

pub fn render_technical(
    model: &CanonicalModel,
    threats: &[Threat],
    risks: &[Risk],
    controls: &[ControlImplementation],
    findings: &[Finding],
    analysis_id: Option<&str>,
) -> AppResult<String> {
    let mut env = Environment::new();
    env.add_template("technical", TECHNICAL)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmpl = env
        .get_template("technical")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    tmpl.render(context! {
        model => context! { name => model.name, id => model.id },
        revision => context! { id => "current" },
        analysis => context! {
            id => analysis_id.unwrap_or("n/a"),
            rule_pack_version => "core@1.0.0",
            risk_model_version => "5x5@1.0.0",
        },
        architecture => context! { summary => architecture_summary(model) },
        threats => markdown_list(threats.iter().map(|t| format!("- [{}] {} ({})", t.severity, t.title, t.status))),
        risks => markdown_list(risks.iter().map(|r| format!("- {} score={} status={}", r.title, r.final_score, r.status))),
        controls => markdown_list(controls.iter().map(|c| format!("- {} ({})", c.control_id, c.status))),
        evidence => "See evidence records attached to the model.",
        remediation => markdown_list(findings.iter().map(|f| format!("- [{}] {}", f.status, f.title))),
    })
    .map_err(|e| AppError::Internal(e.to_string()))
}

pub fn render_executive(
    model: &CanonicalModel,
    threats: &[Threat],
    risks: &[Risk],
    controls: &[ControlImplementation],
    candidates: &[ThreatCandidate],
    analysis_id: Option<&str>,
) -> AppResult<String> {
    let open_high = risks
        .iter()
        .filter(|r| r.final_score >= 12 && r.status == "open")
        .count();
    let verified = controls
        .iter()
        .filter(|c| c.status == "verified" || c.status == "implemented")
        .count();
    let mut env = Environment::new();
    env.add_template("executive", EXECUTIVE)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmpl = env
        .get_template("executive")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    tmpl.render(context! {
        posture => if open_high == 0 { "Acceptable pending remaining treatments" } else { "Elevated — high risks remain open" },
        risk_overview => format!("{} risks, {} open high/critical", risks.len(), open_high),
        top_risks => markdown_list(risks.iter().take(5).map(|r| format!("- {} (score {})", r.title, r.final_score))),
        control_coverage => format!("{}/{} controls implemented or verified", verified, controls.len()),
        remediation_summary => format!("{} formal threats, {} candidates awaiting review", threats.len(), candidates.iter().filter(|c| c.status == "candidate").count()),
        analysis_snapshot => format!("Model `{}` / analysis {}", model.name, analysis_id.unwrap_or("n/a")),
    })
    .map_err(|e| AppError::Internal(e.to_string()))
}

fn architecture_summary(model: &CanonicalModel) -> String {
    format!(
        "{} elements, {} flows, {} boundaries",
        model.elements.len(),
        model.flows.len(),
        model.boundaries.len()
    )
}

fn markdown_list<I: Iterator<Item = String>>(items: I) -> String {
    let text = items.collect::<Vec<_>>().join("\n");
    if text.is_empty() {
        "_None_".to_string()
    } else {
        text
    }
}
