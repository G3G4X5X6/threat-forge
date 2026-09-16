use minijinja::{context, Environment};

use crate::canonical::CanonicalModel;
use crate::domain::{
    ControlImplementation, Evidence, Finding, RemediationTask, Risk, Threat, ThreatCandidate,
};
use crate::error::{AppError, AppResult};

const EXECUTIVE: &str = include_str!("../../templates/report-executive.md");
const TECHNICAL: &str = include_str!("../../templates/report-technical.md");

#[allow(clippy::too_many_arguments)]
pub fn render_technical(
    model: &CanonicalModel,
    threats: &[Threat],
    risks: &[Risk],
    controls: &[ControlImplementation],
    findings: &[Finding],
    evidence: &[Evidence],
    remediations: &[RemediationTask],
    analysis_id: Option<&str>,
    rule_pack_version: &str,
) -> AppResult<String> {
    let mut env = Environment::new();
    env.add_template("technical", TECHNICAL)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmpl = env
        .get_template("technical")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let remediation_rows = if remediations.is_empty() {
        markdown_list(
            findings
                .iter()
                .map(|f| format!("- [{}] Remediate {}", f.status, f.title)),
        )
    } else {
        markdown_list(
            remediations
                .iter()
                .map(|t| format!("- [{}] {}", t.status, t.title)),
        )
    };
    tmpl.render(context! {
        model => context! { name => model.name, id => model.id },
        revision => context! { id => "current" },
        analysis => context! {
            id => analysis_id.unwrap_or("n/a"),
            rule_pack_version => rule_pack_version,
            risk_model_version => "5x5@1.0.0",
        },
        architecture => context! { summary => architecture_summary(model) },
        threats => markdown_list(threats.iter().map(|t| format!("- [{}] {} ({})", t.severity, t.title, t.status))),
        risks => markdown_list(risks.iter().map(|r| format!("- {} score={} status={}", r.title, r.final_score, r.status))),
        controls => markdown_list(controls.iter().map(|c| format!("- {} ({})", c.control_id, c.status))),
        evidence => cited_evidence(threats, evidence),
        remediation => remediation_rows,
    })
    .map_err(|e| AppError::Internal(e.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub fn render_executive(
    model: &CanonicalModel,
    threats: &[Threat],
    risks: &[Risk],
    controls: &[ControlImplementation],
    candidates: &[ThreatCandidate],
    evidence: &[Evidence],
    analysis_id: Option<&str>,
    rule_pack_version: &str,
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
        top_risks => markdown_list(risks.iter().take(5).map(|r| {
            match r.threat_id.as_deref().and_then(|id| evidence_for_threat(id, threats, evidence)) {
                Some(text) => format!("- {} (score {}) — {}", r.title, r.final_score, text),
                None => format!("- {} (score {})", r.title, r.final_score),
            }
        })),
        control_coverage => format!("{}/{} controls implemented or verified", verified, controls.len()),
        remediation_summary => format!("{} formal threats, {} candidates awaiting review", threats.len(), candidates.iter().filter(|c| c.status == "candidate").count()),
        analysis_snapshot => format!(
            "Model `{}` / analysis {} / packs {}",
            model.name,
            analysis_id.unwrap_or("n/a"),
            rule_pack_version
        ),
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

fn evidence_text(raw: &str) -> String {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| {
            value
                .get("text")
                .and_then(|text| text.as_str())
                .map(str::to_string)
        })
        .filter(|text| !text.trim().is_empty())
        .unwrap_or_else(|| raw.trim().to_string())
}

fn evidence_for_threat(
    threat_id: &str,
    threats: &[Threat],
    evidence: &[Evidence],
) -> Option<String> {
    evidence
        .iter()
        .filter(|row| {
            row.related_type.as_deref() == Some("threat")
                && row.related_id.as_deref() == Some(threat_id)
        })
        .filter_map(|row| row.body.as_deref().map(evidence_text))
        .find(|text| !text.is_empty())
        .or_else(|| {
            threats
                .iter()
                .find(|threat| threat.id == threat_id)
                .and_then(|threat| threat.description.as_deref().map(evidence_text))
                .filter(|text| !text.is_empty())
        })
}

fn cited_evidence(threats: &[Threat], evidence: &[Evidence]) -> String {
    let mut lines = Vec::new();
    for row in evidence {
        if row.related_type.as_deref() != Some("threat") {
            continue;
        }
        let title = threats
            .iter()
            .find(|threat| Some(threat.id.as_str()) == row.related_id.as_deref())
            .map(|threat| threat.title.as_str())
            .unwrap_or(row.title.as_str());
        let text = row.body.as_deref().map(evidence_text).unwrap_or_default();
        if text.is_empty() {
            continue;
        }
        lines.push(format!("- {title} — {text}"));
    }
    if lines.is_empty() {
        for threat in threats {
            let text = threat
                .description
                .as_deref()
                .map(evidence_text)
                .unwrap_or_default();
            if text.is_empty() {
                continue;
            }
            lines.push(format!("- {} — {}", threat.title, text));
        }
    }
    markdown_list(lines.into_iter())
}

fn markdown_list<I: Iterator<Item = String>>(items: I) -> String {
    let text = items.collect::<Vec<_>>().join("\n");
    if text.is_empty() {
        "_None_".to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::CanonicalModel;
    use crate::domain::{Finding, RemediationTask, Risk, Threat};

    fn model() -> CanonicalModel {
        CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm-1
name: Checkout API
"#,
        )
        .unwrap()
    }

    fn threat() -> Threat {
        Threat {
            id: "t1".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            candidate_id: None,
            library_id: None,
            title: "Missing auth".into(),
            description: Some(r#"{"text":"No auth on inbound HTTPS"}"#.into()),
            status: "open".into(),
            severity: "high".into(),
            stride: Some("spoofing".into()),
            generated_by: None,
            confidence: None,
            affected_element_ids_json: "[]".into(),
            evidence_ids_json: "[]".into(),
            created_by: None,
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    fn risk() -> Risk {
        Risk {
            id: "r1".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            threat_id: Some("t1".into()),
            scenario_id: None,
            title: "Missing auth".into(),
            status: "open".into(),
            calculated_likelihood: 4,
            calculated_impact: 4,
            calculated_score: 16,
            override_likelihood: None,
            override_impact: None,
            override_score: None,
            final_likelihood: 4,
            final_impact: 4,
            final_score: 16,
            override_reason: None,
            overridden_by: None,
            overridden_at: None,
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    fn finding() -> Finding {
        Finding {
            id: "f1".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            threat_id: Some("t1".into()),
            risk_id: Some("r1".into()),
            title: "Missing auth".into(),
            status: "open".into(),
            severity: "high".into(),
            source: "accepted_candidate".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    fn remediation() -> RemediationTask {
        RemediationTask {
            id: "m1".into(),
            organization_id: "org".into(),
            finding_id: "f1".into(),
            title: "Remediate Missing auth".into(),
            status: "open".into(),
            assignee: None,
            due_at: None,
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    #[test]
    fn technical_report_quotes_threat_evidence_instead_of_a_placeholder() {
        let body = render_technical(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[finding()],
            &[],
            &[remediation()],
            None,
            "core@1.0.0+stride@1.0.0",
        )
        .unwrap();
        assert!(body.contains("No auth on inbound HTTPS"), "{body}");
        assert!(
            !body.contains("See evidence records attached to the model."),
            "{body}"
        );
        assert!(body.contains("Remediate Missing auth"), "{body}");
        assert!(body.contains("core@1.0.0+stride@1.0.0"), "{body}");
    }

    #[test]
    fn executive_report_cites_evidence_for_open_high_risks() {
        let body = render_executive(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[],
            &[],
            None,
            "web@1.0.0+api@1.0.0",
        )
        .unwrap();
        assert!(body.contains("No auth on inbound HTTPS"), "{body}");
        assert!(body.contains("web@1.0.0+api@1.0.0"), "{body}");
    }
}
