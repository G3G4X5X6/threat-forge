use minijinja::{context, Environment};

use crate::canonical::CanonicalModel;
use crate::domain::{
    ControlImplementation, Evidence, Finding, RemediationTask, Risk, Threat, ThreatCandidate,
};
use crate::error::{AppError, AppResult};

const EXECUTIVE_MD: &str = include_str!("../../templates/report-executive.md");
const TECHNICAL_MD: &str = include_str!("../../templates/report-technical.md");
const EXECUTIVE_HTML: &str = include_str!("../../templates/report-executive.html");
const TECHNICAL_HTML: &str = include_str!("../../templates/report-technical.html");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Markdown,
    Html,
}

impl ReportFormat {
    pub fn parse(value: Option<&str>) -> AppResult<Self> {
        match value
            .unwrap_or("markdown")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "markdown" | "md" => Ok(Self::Markdown),
            "html" => Ok(Self::Html),
            other => Err(AppError::Validation(format!(
                "unsupported report format: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Html => "html",
        }
    }
}

pub fn builtin_template(kind: &str, format: ReportFormat) -> AppResult<&'static str> {
    match (kind, format) {
        ("technical", ReportFormat::Markdown) => Ok(TECHNICAL_MD),
        ("technical", ReportFormat::Html) => Ok(TECHNICAL_HTML),
        ("executive", ReportFormat::Markdown) => Ok(EXECUTIVE_MD),
        ("executive", ReportFormat::Html) => Ok(EXECUTIVE_HTML),
        (other, _) => Err(AppError::Validation(format!(
            "unsupported report kind: {other}"
        ))),
    }
}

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
    format: ReportFormat,
    template_override: Option<&str>,
    catalog: &[(String, String)],
) -> AppResult<String> {
    let remediation_rows = if remediations.is_empty() {
        item_list(
            findings
                .iter()
                .map(|f| format!("[{}] Remediate {}", f.status, f.title)),
            format,
        )
    } else {
        item_list(
            remediations
                .iter()
                .map(|t| format!("[{}] {}", t.status, t.title)),
            format,
        )
    };
    let template_name = "technical";
    let builtin = match format {
        ReportFormat::Markdown => TECHNICAL_MD,
        ReportFormat::Html => TECHNICAL_HTML,
    };
    let template_src = template_override.unwrap_or(builtin);
    let mut env = Environment::new();
    if format == ReportFormat::Html {
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    }
    env.add_template(template_name, template_src)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmpl = env
        .get_template(template_name)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let diagram = if format == ReportFormat::Html {
        crate::engines::diagram::render_svg(model)
    } else {
        String::new()
    };
    tmpl.render(context! {
        model => context! { name => model.name, id => model.id },
        revision => context! { id => "current" },
        analysis => context! {
            id => analysis_id.unwrap_or("n/a"),
            rule_pack_version => rule_pack_version,
            risk_model_version => "5x5@1.0.0",
        },
        architecture => context! {
            summary => architecture_summary(model),
            elements => architecture_elements(model, format),
            flows => architecture_flows(model, format),
            boundaries => architecture_boundaries(model, format),
            diagram => diagram,
        },
        threats => item_list(
            threats.iter().map(|t| format!("[{}] {} ({})", t.severity, t.title, t.status)),
            format,
        ),
        risks => item_list(
            risks.iter().map(|r| format!("{} score={} status={}", r.title, r.final_score, r.status)),
            format,
        ),
        controls => item_list(
            controls
                .iter()
                .map(|c| control_line(c, evidence, catalog)),
            format,
        ),
        evidence => cited_evidence(threats, controls, evidence, format),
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
    format: ReportFormat,
    template_override: Option<&str>,
) -> AppResult<String> {
    let open_high = risks
        .iter()
        .filter(|r| r.final_score >= 12 && r.status == "open")
        .count();
    let verified = controls
        .iter()
        .filter(|c| c.status == "verified" || c.status == "implemented")
        .count();
    let template_name = "executive";
    let builtin = match format {
        ReportFormat::Markdown => EXECUTIVE_MD,
        ReportFormat::Html => EXECUTIVE_HTML,
    };
    let template_src = template_override.unwrap_or(builtin);
    let mut env = Environment::new();
    if format == ReportFormat::Html {
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    }
    env.add_template(template_name, template_src)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmpl = env
        .get_template(template_name)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let diagram = if format == ReportFormat::Html {
        crate::engines::diagram::render_svg(model)
    } else {
        String::new()
    };
    tmpl.render(context! {
        posture => if open_high == 0 { "Acceptable pending remaining treatments" } else { "Elevated — high risks remain open" },
        risk_overview => format!("{} risks, {} open high/critical", risks.len(), open_high),
        top_risks => item_list(risks.iter().take(5).map(|r| {
            match r.threat_id.as_deref().and_then(|id| evidence_for_threat(id, threats, evidence)) {
                Some(text) => format!("{} (score {}) — {}", r.title, r.final_score, text),
                None => format!("{} (score {})", r.title, r.final_score),
            }
        }), format),
        control_coverage => format!("{}/{} controls implemented or verified", verified, controls.len()),
        remediation_summary => format!("{} formal threats, {} candidates awaiting review", threats.len(), candidates.iter().filter(|c| c.status == "candidate").count()),
        analysis_snapshot => format!(
            "Model `{}` / analysis {} / packs {}",
            model.name,
            analysis_id.unwrap_or("n/a"),
            rule_pack_version
        ),
        architecture => context! { diagram => diagram },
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

fn architecture_elements(model: &CanonicalModel, format: ReportFormat) -> String {
    item_list(
        model.elements.iter().map(|el| {
            let subtype = el
                .subtype
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| format!("/{s}"))
                .unwrap_or_default();
            format!("{} — {}{}", el.name, el.type_name, subtype)
        }),
        format,
    )
}

fn architecture_flows(model: &CanonicalModel, format: ReportFormat) -> String {
    let names: std::collections::HashMap<&str, &str> = model
        .elements
        .iter()
        .map(|el| (el.id.as_str(), el.name.as_str()))
        .collect();
    item_list(
        model.flows.iter().map(|flow| {
            let source = names
                .get(flow.source_id.as_str())
                .copied()
                .unwrap_or(flow.source_id.as_str());
            let target = names
                .get(flow.target_id.as_str())
                .copied()
                .unwrap_or(flow.target_id.as_str());
            let protocol = flow
                .protocol
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("unspecified");
            format!("{source} → {target} ({protocol})")
        }),
        format,
    )
}

fn architecture_boundaries(model: &CanonicalModel, format: ReportFormat) -> String {
    item_list(model.boundaries.iter().map(|b| b.name.clone()), format)
}

fn control_line(
    control: &ControlImplementation,
    evidence: &[Evidence],
    catalog: &[(String, String)],
) -> String {
    let mut line = format!("{} ({})", control.control_id, control.status);
    if let Some(owner) = control.owner.as_deref().filter(|value| !value.is_empty()) {
        line.push_str(&format!(" owner={owner}"));
    }
    if let Some(notes) = control
        .notes
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        line.push_str(&format!(" — {notes}"));
    }
    if let Some((_, required)) = catalog
        .iter()
        .find(|(id, req)| id == &control.control_id && !req.trim().is_empty())
    {
        line.push_str(&format!(" — required: {required}"));
    }
    if let Some(text) = evidence
        .iter()
        .filter(|row| {
            row.related_type.as_deref() == Some("control")
                && row.related_id.as_deref() == Some(control.id.as_str())
        })
        .filter_map(|row| row.body.as_deref().map(evidence_text))
        .find(|text| !text.is_empty())
    {
        line.push_str(&format!(" — evidence: {text}"));
    }
    line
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

fn cited_evidence(
    threats: &[Threat],
    controls: &[ControlImplementation],
    evidence: &[Evidence],
    format: ReportFormat,
) -> String {
    let mut lines = Vec::new();
    for row in evidence {
        let related = row.related_type.as_deref().unwrap_or("");
        if related != "threat" && related != "control" {
            continue;
        }
        let title = if related == "control" {
            controls
                .iter()
                .find(|control| Some(control.id.as_str()) == row.related_id.as_deref())
                .map(|control| control.control_id.as_str())
                .unwrap_or(row.title.as_str())
        } else {
            threats
                .iter()
                .find(|threat| Some(threat.id.as_str()) == row.related_id.as_deref())
                .map(|threat| threat.title.as_str())
                .unwrap_or(row.title.as_str())
        };
        let text = row.body.as_deref().map(evidence_text).unwrap_or_default();
        if text.is_empty() {
            continue;
        }
        lines.push(format!("{title} — {text}"));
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
            lines.push(format!("{} — {}", threat.title, text));
        }
    }
    item_list(lines.into_iter(), format)
}

fn item_list<I: Iterator<Item = String>>(items: I, format: ReportFormat) -> String {
    let items: Vec<String> = items.collect();
    if items.is_empty() {
        return match format {
            ReportFormat::Markdown => "_None_".to_string(),
            ReportFormat::Html => r#"<p class="empty">None</p>"#.to_string(),
        };
    }
    match format {
        ReportFormat::Markdown => items
            .into_iter()
            .map(|line| format!("- {line}"))
            .collect::<Vec<_>>()
            .join("\n"),
        ReportFormat::Html => {
            let mut out = String::from("<ul>\n");
            for line in items {
                out.push_str("  <li>");
                out.push_str(&escape_html(&line));
                out.push_str("</li>\n");
            }
            out.push_str("</ul>");
            out
        }
    }
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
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
elements:
  - id: internet
    type: external_entity
    name: Internet User
  - id: api
    type: process
    name: API Service
flows:
  - id: f1
    source_id: internet
    target_id: api
    protocol: https
boundaries:
  - id: edge
    name: Edge Zone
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
            taxonomy_json: "[]".into(),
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
            fingerprint: None,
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
            "core@1.0.0+stride@1.0.0+attack@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
        )
        .unwrap();
        assert!(body.contains("No auth on inbound HTTPS"), "{body}");
        assert!(
            !body.contains("See evidence records attached to the model."),
            "{body}"
        );
        assert!(body.contains("Remediate Missing auth"), "{body}");
        assert!(
            body.contains("core@1.0.0+stride@1.0.0+attack@1.0.0"),
            "{body}"
        );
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
            ReportFormat::Markdown,
            None,
        )
        .unwrap();
        assert!(body.contains("No auth on inbound HTTPS"), "{body}");
        assert!(body.contains("web@1.0.0+api@1.0.0"), "{body}");
    }

    #[test]
    fn technical_html_report_escapes_and_lists_evidence() {
        let mut nasty = threat();
        nasty.title = "A <script>alert(1)</script>".into();
        nasty.description = Some(r#"{"text":"Need <b>auth</b>"}"#.into());
        let body = render_technical(
            &model(),
            &[nasty],
            &[risk()],
            &[],
            &[finding()],
            &[],
            &[remediation()],
            Some("run-1"),
            "core@1.0.0",
            ReportFormat::Html,
            None,
            &[],
        )
        .unwrap();
        assert!(body.contains("<!DOCTYPE html>"), "{body}");
        assert!(body.contains("&lt;script&gt;"), "{body}");
        assert!(!body.contains("<script>alert(1)</script>"), "{body}");
        assert!(body.contains("Need &lt;b&gt;auth&lt;/b&gt;"), "{body}");
        assert!(body.contains("<ul>"), "{body}");
        assert!(body.contains("Technical Threat Model Report"), "{body}");
        assert!(body.contains("Internet User — external_entity"), "{body}");
        assert!(
            body.contains("Internet User → API Service (https)"),
            "{body}"
        );
        assert!(body.contains("Edge Zone"), "{body}");
        assert!(body.contains("@media print"), "{body}");
        assert!(body.contains("<svg"), "{body}");
        assert!(
            body.contains("No architecture to draw.") || body.contains("<rect"),
            "{body}"
        );
    }

    #[test]
    fn technical_markdown_does_not_inline_svg() {
        let body = render_technical(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[finding()],
            &[],
            &[remediation()],
            None,
            "core@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
        )
        .unwrap();
        assert!(!body.contains("<svg"), "{body}");
        assert!(body.contains("Internet User"), "{body}");
    }

    fn control() -> ControlImplementation {
        ControlImplementation {
            id: "c1".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            control_id: "authentication-required".into(),
            threat_id: Some("t1".into()),
            status: "verified".into(),
            owner: Some("edge-team".into()),
            notes: Some("Okta on the public API".into()),
            created_at: "now".into(),
            updated_at: "now".into(),
        }
    }

    fn control_evidence() -> Evidence {
        Evidence {
            id: "e-ctrl".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            kind: "note".into(),
            title: "Login challenge".into(),
            body: Some(r#"{"text":"login screenshot from staging"}"#.into()),
            url: None,
            storage_ref: None,
            related_type: Some("control".into()),
            related_id: Some("c1".into()),
            created_by: "u1".into(),
            created_at: "now".into(),
        }
    }

    #[test]
    fn technical_report_cites_control_evidence_and_catalog_requirements() {
        let catalog = [(
            "authentication-required".into(),
            "Record the login challenge".into(),
        )];
        let body = render_technical(
            &model(),
            &[threat()],
            &[risk()],
            &[control()],
            &[finding()],
            &[control_evidence()],
            &[remediation()],
            None,
            "core@1.0.0",
            ReportFormat::Markdown,
            None,
            &catalog,
        )
        .unwrap();
        assert!(
            body.contains("authentication-required (verified)"),
            "{body}"
        );
        assert!(body.contains("edge-team"), "{body}");
        assert!(body.contains("Okta on the public API"), "{body}");
        assert!(body.contains("Record the login challenge"), "{body}");
        assert!(body.contains("login screenshot from staging"), "{body}");
    }

    #[test]
    fn executive_html_embeds_architecture_svg() {
        let body = render_executive(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[],
            &[],
            None,
            "core@1.0.0",
            ReportFormat::Html,
            None,
        )
        .unwrap();
        assert!(body.contains("<svg"), "{body}");
        assert!(body.contains("Architecture"), "{body}");
    }
}
