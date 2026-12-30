use minijinja::{context, Environment};

use crate::canonical::CanonicalModel;
use crate::domain::{
    ControlImplementation, Evidence, Finding, RemediationTask, Risk, SecurityRequirement, Threat,
    ThreatCandidate, ThreatScenario,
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

#[derive(Debug, Clone)]
pub struct ReportVerification {
    pub implementation_id: String,
    pub result: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReportException {
    pub rule_id: String,
    pub reason: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReportReference {
    pub title: String,
    pub url: String,
    pub related_type: String,
}

#[derive(Debug, Clone)]
pub struct ReportComment {
    pub author: String,
    pub body: String,
    pub related_type: Option<String>,
}

fn attack_path_lines(model: &CanonicalModel) -> Vec<String> {
    let report = crate::engines::attack_path::reason_attack_paths(model, 25);
    if report.paths.is_empty() {
        return vec!["No reasoned attack paths for this architecture.".into()];
    }
    report
        .paths
        .iter()
        .map(|path| {
            let techniques = if path.technique_keys.is_empty() {
                "none".into()
            } else {
                path.technique_keys.join(", ")
            };
            let boundary = if path.crosses_trust_boundary {
                "crosses trust boundary"
            } else {
                "same trust zone"
            };
            format!(
                "{} — {} hops; techniques {}; {}",
                path.summary,
                path.hops.len(),
                techniques,
                boundary
            )
        })
        .collect()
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
    candidates: &[ThreatCandidate],
    analysis_id: Option<&str>,
    rule_pack_version: &str,
    // The risk model label the Analysis section names, resolved by the caller.
    risk_model_version: &str,
    format: ReportFormat,
    template_override: Option<&str>,
    catalog: &[(String, String)],
    verifications: &[ReportVerification],
    scenarios: &[ThreatScenario],
    exceptions: &[ReportException],
    references: &[ReportReference],
    comments: &[ReportComment],
    requirements: &[SecurityRequirement],
) -> AppResult<String> {
    let remediation_rows = item_list(remediation_lines(remediations, findings), format);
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
            risk_model_version => risk_model_version,
        },
        architecture => context! {
            summary => architecture_summary(model),
            elements => architecture_elements(model, format),
            flows => architecture_flows(model, format),
            boundaries => architecture_boundaries(model, format),
            assets => item_list(inventory_lines(&model.assets), format),
            data => item_list(inventory_lines(&model.data), format),
            diagram => diagram,
        },
        attack_paths => item_list(attack_path_lines(model).into_iter(), format),
        threats => item_list(threat_lines(threats, candidates), format),
        scenarios => item_list(scenario_lines(scenarios, threats), format),
        candidates => item_list(pending_candidate_lines(candidates), format),
        risks => item_list(risk_lines(model, risks, scenarios), format),
        controls => item_list(
            controls
                .iter()
                .map(|c| control_line(c, evidence, catalog, verifications)),
            format,
        ),
        evidence => cited_evidence(threats, controls, evidence, format),
        findings => item_list(finding_lines(findings), format),
        remediation => remediation_rows,
        exceptions => item_list(exception_lines(exceptions), format),
        references => item_list(reference_lines(references), format),
        comments => item_list(comment_lines(comments), format),
        requirements => item_list(requirement_lines(requirements).into_iter(), format),
    })
    .map_err(|e| AppError::Internal(e.to_string()))
}

/// One line per security requirement: the citation, the testable statement, and how it stands.
fn requirement_lines(requirements: &[SecurityRequirement]) -> Vec<String> {
    requirements
        .iter()
        .map(|requirement| {
            let mut line = format!(
                "{} [{}] {} — {}",
                requirement.code, requirement.status, requirement.title, requirement.statement
            );
            if let Some(method) = requirement
                .verification_method
                .as_deref()
                .map(str::trim)
                .filter(|method| !method.is_empty())
            {
                line.push_str(&format!(" (verified by {method})"));
            }
            if let Some(procedure) = requirement
                .verification_procedure
                .as_deref()
                .map(str::trim)
                .filter(|procedure| !procedure.is_empty())
            {
                line.push_str(&format!(": {procedure}"));
            }
            line
        })
        .collect()
}

/// The gate's view of a report's risk rows when the caller did not hand one over. The level is
/// resolved against the built-in DREAD ladder, which is what an offline file can be scored
/// against: a file carries no risk model, so a caller with an active model passes its own
/// decision instead.
fn gate_risks(
    model: &CanonicalModel,
    risks: &[Risk],
    def: &crate::engines::risk::RiskModelDef,
) -> Vec<crate::engines::gate::GateRisk> {
    risks
        .iter()
        .map(|risk| crate::engines::gate::GateRisk {
            id: risk.id.clone(),
            title: risk.title.clone(),
            status: risk.status.clone(),
            final_score: risk.final_score,
            level: crate::engines::risk::risk_level(def, risk.final_score),
            // A file carries its treatments, so an expired acceptance is visible offline too.
            accept_expires_at: model.latest_accept_expires_at(&risk.id),
        })
        .collect()
}

fn gate_candidates(candidates: &[ThreatCandidate]) -> Vec<crate::engines::gate::GateCandidate> {
    candidates
        .iter()
        .map(|candidate| crate::engines::gate::GateCandidate {
            id: candidate.id.clone(),
            title: candidate.title.clone(),
            status: candidate.status.clone(),
            severity: candidate.severity.clone(),
            suppression_expires_at: candidate.suppression_expires_at.clone(),
        })
        .collect()
}

fn gate_findings(findings: &[Finding]) -> Vec<crate::engines::gate::GateFinding> {
    findings
        .iter()
        .map(|finding| crate::engines::gate::GateFinding {
            id: finding.id.clone(),
            title: finding.title.clone(),
            status: finding.status.clone(),
            severity: finding.severity.clone(),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn render_executive(
    model: &CanonicalModel,
    threats: &[Threat],
    risks: &[Risk],
    controls: &[ControlImplementation],
    candidates: &[ThreatCandidate],
    evidence: &[Evidence],
    findings: &[Finding],
    remediations: &[RemediationTask],
    analysis_id: Option<&str>,
    rule_pack_version: &str,
    format: ReportFormat,
    template_override: Option<&str>,
    // The caller's gate decision, so the report's posture sentence and the release gate cannot
    // disagree. `None` falls back to the default policy over the rows at hand.
    gate: Option<&crate::engines::gate::GateDecision>,
    // The risk model whose ladder turns a score into a band. None reads scores against the
    // built-in DREAD ladder.
    risk_model: Option<&crate::engines::risk::RiskModelDef>,
) -> AppResult<String> {
    let default_def = crate::engines::risk::RiskModelDef::default();
    let def = risk_model.unwrap_or(&default_def);
    let decision = match gate {
        Some(decision) => decision.clone(),
        None => {
            let now = crate::ids::now();
            crate::engines::gate::evaluate_with_candidates(
                &crate::engines::gate::GatePolicy::default(),
                &gate_risks(model, risks, def),
                &gate_findings(findings),
                &[],
                &gate_candidates(candidates),
                &now[..10],
                &now,
            )
        }
    };
    let open_high = decision.open_high_risks;
    let open_high_findings = decision.open_high_findings;
    let posture = decision.posture.as_str();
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
    // The bar the posture was judged by, so a reader is not left to infer it from the verdict.
    let release_policy = crate::engines::gate::policy_summary(&decision.policy);
    tmpl.render(context! {
        posture => posture,
        release_policy => release_policy,
        risk_overview => format!(
            "{} risks, {} open high/critical; {} open high findings",
            risks.len(),
            open_high,
            open_high_findings
        ),
        top_risks => item_list(risks.iter().take(5).map(|r| {
            let scored = crate::engines::risk::risk_level(def, r.final_score);
            let total = risk_score_text(r);
            match r.threat_id.as_deref().and_then(|id| evidence_for_threat(id, threats, evidence)) {
                Some(text) => format!("{} (score {}, {}) — {}", r.title, total, scored, text),
                None => format!("{} (score {}, {})", r.title, total, scored),
            }
        }), format),
        control_coverage => format!("{}/{} controls implemented or verified", verified, controls.len()),
        findings => item_list(finding_lines(findings), format),
        remediation_summary => item_list(remediation_lines(remediations, findings), format),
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
            let mut line = format!("{source} → {target} ({protocol})");
            for key in [
                "classification",
                "confidentiality",
                "integrity",
                "availability",
            ] {
                let value = flow
                    .properties
                    .get(key)
                    .and_then(|item| item.as_str())
                    .map(str::trim)
                    .filter(|item| !item.is_empty());
                if let Some(value) = value {
                    line.push_str(&format!(" {key}={value}"));
                }
            }
            line
        }),
        format,
    )
}

fn architecture_boundaries(model: &CanonicalModel, format: ReportFormat) -> String {
    item_list(
        model
            .boundaries
            .iter()
            .map(|boundary| boundary.name.clone()),
        format,
    )
}

fn inventory_lines(rows: &[serde_json::Value]) -> impl Iterator<Item = String> + '_ {
    rows.iter().filter_map(|row| {
        let name = row
            .get("name")
            .and_then(|value| value.as_str())
            .filter(|name| !name.is_empty())?;
        let qualifiers: Vec<String> = ["classification", "sensitivity"]
            .into_iter()
            .filter_map(|key| {
                row.get(key)
                    .and_then(|value| value.as_str())
                    .filter(|value| !value.is_empty())
                    .map(|value| format!("{key} {value}"))
            })
            .collect();
        let mut line = if qualifiers.is_empty() {
            name.to_string()
        } else {
            format!("{name} — {}", qualifiers.join(", "))
        };
        if let Some(description) = row
            .get("description")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
        {
            line.push_str(" — ");
            line.push_str(description);
        }
        Some(line)
    })
}

fn control_line(
    control: &ControlImplementation,
    evidence: &[Evidence],
    catalog: &[(String, String)],
    verifications: &[ReportVerification],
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
    if let Some(verification) = verifications
        .iter()
        .find(|row| row.implementation_id == control.id)
    {
        let result = verification.result.trim();
        if !result.is_empty() {
            line.push_str(&format!(" — verification {result}"));
            if let Some(notes) = verification
                .notes
                .as_deref()
                .map(str::trim)
                .filter(|notes| !notes.is_empty())
            {
                line.push_str(&format!(": {notes}"));
            }
        }
    }
    line
}

/// A risk's total as a reader expects it. A CVSS risk stores tenths of the published base score, so
/// it prints as `9.8` rather than `98`; the other methods' totals are already integers.
fn risk_score_text(risk: &Risk) -> String {
    if risk.scoring_method == "cvss_31" {
        format!("{:.1}", risk.final_score as f64 / 10.0)
    } else {
        risk.final_score.to_string()
    }
}

/// The same rendering for a stored total that is not the risk's current one, so an original score
/// reads on the same scale as the method that produced it.
fn score_text_for(method: &str, score: i64) -> String {
    if method == "cvss_31" {
        format!("{:.1}", score as f64 / 10.0)
    } else {
        score.to_string()
    }
}

/// The vector behind a CVSS risk's total, if it has one.
///
/// A base score on its own is not checkable: a reader with a CVSS calculator can reproduce `9.8`
/// from its vector and cannot from the number alone, so a report that states the score without the
/// vector is asking to be taken on trust. Derived from the stored metrics — the same metrics the
/// score came from — so it cannot drift from them.
fn risk_vector(risk: &Risk) -> Option<String> {
    let raw = risk
        .override_breakdown_json
        .as_deref()
        .or(Some(risk.calculated_breakdown_json.as_str()))?;
    match serde_json::from_str::<crate::engines::risk::RiskBreakdown>(raw).ok()? {
        crate::engines::risk::RiskBreakdown::Cvss31(metrics) => metrics.vector().ok(),
        _ => None,
    }
}

fn risk_status_text(model: &CanonicalModel, risk: &Risk, today: &str) -> String {
    if risk.status != "accepted" {
        return risk.status.clone();
    }
    let Some(expires) = model.latest_accept_expires_at(&risk.id) else {
        return risk.status.clone();
    };
    // The gate and executive posture already treat a past review date as open work. The technical
    // risk list must say so too: `status=accepted` alone looks settled while release is blocked.
    if expires.as_str() < today {
        format!("accepted (expired {expires})")
    } else {
        format!("accepted (review by {expires})")
    }
}

fn risk_lines<'a>(
    model: &'a CanonicalModel,
    risks: &'a [Risk],
    scenarios: &'a [ThreatScenario],
) -> impl Iterator<Item = String> + 'a {
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    risks.iter().map(move |risk| {
        let mut line = format!(
            "{} score={} status={}",
            risk.title,
            risk_score_text(risk),
            risk_status_text(model, risk, &today)
        );
        if let Some(vector) = risk_vector(risk) {
            line.push_str(&format!(" — {vector}"));
        }
        // A re-scored risk carries its first total in the report too: a reader comparing releases
        // needs to know the current number was reached from another one, not recorded that way.
        if let (Some(method), Some(original)) =
            (risk.original_scoring_method.as_deref(), risk.original_score)
        {
            line.push_str(&format!(
                " (first scored {method} {})",
                score_text_for(method, original)
            ));
        }
        if let Some(id) = risk
            .scenario_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            match scenarios.iter().find(|scenario| scenario.id == id) {
                Some(scenario) => line.push_str(&format!(" — scenario {}", scenario.title)),
                None => line.push_str(" — scenario missing"),
            }
        }
        line
    })
}

fn scenario_lines<'a>(
    scenarios: &'a [ThreatScenario],
    threats: &'a [Threat],
) -> impl Iterator<Item = String> + 'a {
    scenarios.iter().map(move |scenario| {
        let mut line = scenario.title.clone();
        match threats
            .iter()
            .find(|threat| threat.id == scenario.threat_id)
        {
            Some(threat) => line.push_str(&format!(" — threat {}", threat.title)),
            None => line.push_str(" — threat missing"),
        }
        if let Some(actor) = scenario
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|actor| !actor.is_empty())
        {
            line.push_str(&format!(" — actor {actor}"));
        }
        if let Some(description) = scenario
            .description
            .as_deref()
            .map(str::trim)
            .filter(|description| !description.is_empty())
        {
            line.push_str(&format!(": {description}"));
        }
        line
    })
}

fn threat_lines<'a>(
    threats: &'a [Threat],
    candidates: &'a [ThreatCandidate],
) -> impl Iterator<Item = String> + 'a {
    threats
        .iter()
        .map(move |threat| threat_line(threat, candidates))
}

fn threat_line(threat: &Threat, candidates: &[ThreatCandidate]) -> String {
    let mut line = format!("[{}] {} ({})", threat.severity, threat.title, threat.status);
    let candidate_id = threat
        .candidate_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    if let Some(id) = candidate_id {
        if let Some(candidate) = candidates.iter().find(|candidate| candidate.id == id) {
            append_candidate_origin(&mut line, candidate);
        } else {
            line.push_str(" — originating candidate missing");
        }
    } else if threat.generated_by.as_deref() == Some("library") {
        match threat
            .library_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            Some(library_id) => line.push_str(&format!(" — library {library_id}")),
            None => line.push_str(" — library"),
        }
    } else if threat.generated_by.as_deref() == Some("manual") {
        // No rule fired and no library item was instantiated, so the report says so instead of
        // leaving the reader to guess where the threat came from.
        line.push_str(" — recorded manually");
    }
    line
}

fn append_candidate_origin(line: &mut String, candidate: &ThreatCandidate) {
    line.push_str(&format!(" — {}", candidate.rule_id));
    if let Some(text) = json_text_field(&candidate.evidence_json) {
        line.push_str(&format!(" — {text}"));
    }
    for cite in explanation_citations(&candidate.explanation_json) {
        line.push_str(&format!(" — {cite}"));
    }
    for recommendation in recommendation_lines(&candidate.recommendations_json) {
        line.push_str(&format!(" — {recommendation}"));
    }
}

fn pending_candidate_lines(candidates: &[ThreatCandidate]) -> impl Iterator<Item = String> + '_ {
    candidates
        .iter()
        .filter(|candidate| candidate.status == "candidate")
        .map(candidate_line)
}

fn candidate_line(candidate: &ThreatCandidate) -> String {
    let mut line = format!(
        "[{}] {} ({}) {}",
        candidate.severity, candidate.title, candidate.status, candidate.rule_id
    );
    if let Some(text) = json_text_field(&candidate.evidence_json) {
        line.push_str(&format!(" — {text}"));
    }
    for cite in explanation_citations(&candidate.explanation_json) {
        line.push_str(&format!(" — {cite}"));
    }
    for recommendation in recommendation_lines(&candidate.recommendations_json) {
        line.push_str(&format!(" — {recommendation}"));
    }
    line
}

fn recommendation_lines(raw: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(rows) = value.as_array() else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for row in rows {
        let Some(text) = row.as_str().map(str::trim).filter(|text| !text.is_empty()) else {
            continue;
        };
        push_unique(&mut lines, text.to_string());
    }
    lines
}

fn json_text_field(raw: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let text = value.get("text")?.as_str()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn explanation_citations(raw: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(context) = value.get("context") else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if let Some(name) = context
        .get("model")
        .and_then(|model| model.get("project"))
        .and_then(|project| project.get("name"))
        .and_then(|name| name.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        lines.push(format!("project {name}"));
    }
    for side in ["element", "source", "target"] {
        let Some(node) = context.get(side) else {
            continue;
        };
        push_named_citations(&mut lines, node.get("data"), "sensitivity");
        push_named_citations(&mut lines, node.get("assets"), "classification");
        push_boundary_citations(&mut lines, node.get("boundaries"), None);
        push_traversal_citations(&mut lines, node.get("traversal"));
    }
    lines
}

fn push_boundary_citations(
    lines: &mut Vec<String>,
    value: Option<&serde_json::Value>,
    host: Option<&str>,
) {
    let Some(rows) = value.and_then(|value| value.as_array()) else {
        return;
    };
    for row in rows {
        let Some(name) = row
            .get("name")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let line = match host {
            Some(host) if !host.is_empty() => format!("{host} / boundary {name}"),
            _ => format!("boundary {name}"),
        };
        push_unique(lines, line);
    }
}

fn push_traversal_citations(lines: &mut Vec<String>, value: Option<&serde_json::Value>) {
    let Some(nodes) = value
        .and_then(|value| value.get("nodes"))
        .and_then(|value| value.as_array())
    else {
        return;
    };
    for node in nodes {
        let host = node
            .get("name")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|name| !name.is_empty());
        let prefix = host.map(|name| format!("{name} / "));
        let before = lines.len();
        push_named_citations(lines, node.get("data"), "sensitivity");
        push_named_citations(lines, node.get("assets"), "classification");
        if let Some(prefix) = prefix {
            for line in lines.iter_mut().skip(before) {
                if !line.starts_with(&prefix) {
                    *line = format!("{prefix}{line}");
                }
            }
        }
        push_boundary_citations(lines, node.get("boundaries"), host);
    }
}

fn push_named_citations(
    lines: &mut Vec<String>,
    value: Option<&serde_json::Value>,
    detail_key: &str,
) {
    let Some(rows) = value.and_then(|value| value.as_array()) else {
        return;
    };
    for row in rows {
        let Some(name) = row
            .get("name")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let detail = row
            .get(detail_key)
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|detail| !detail.is_empty());
        let line = match detail {
            Some(detail) => format!("{name} ({detail})"),
            None => name.to_string(),
        };
        push_unique(lines, line);
    }
}

fn push_unique(lines: &mut Vec<String>, line: String) {
    if !lines.iter().any(|existing| existing == &line) {
        lines.push(line);
    }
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

fn reference_lines(references: &[ReportReference]) -> impl Iterator<Item = String> + '_ {
    references
        .iter()
        .map(|row| format!("{} — {} ({})", row.title, row.url, row.related_type))
}

fn comment_lines(comments: &[ReportComment]) -> impl Iterator<Item = String> + '_ {
    comments.iter().map(|row| {
        let mut line = format!("{}: {}", row.author.trim(), row.body.trim());
        if let Some(related) = row
            .related_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            line.push_str(&format!(" ({related})"));
        }
        line
    })
}

fn exception_lines(exceptions: &[ReportException]) -> impl Iterator<Item = String> + '_ {
    exceptions.iter().map(|row| {
        let mut line = format!("{} — {}", row.rule_id, row.reason);
        if let Some(expires) = row.expires_at.as_deref().filter(|value| !value.is_empty()) {
            line.push_str(&format!(" (expires {expires})"));
        }
        line
    })
}

fn remediation_lines<'a>(
    tasks: &'a [RemediationTask],
    findings: &'a [Finding],
) -> impl Iterator<Item = String> + 'a {
    tasks.iter().map(|task| {
        let finding = findings.iter().find(|row| row.id == task.finding_id);
        let mut line = match finding {
            Some(row) => format!("[{}] {} — finding {}", task.status, task.title, row.title),
            None => format!("[{}] {} — finding missing", task.status, task.title),
        };
        if let Some(assignee) = task
            .assignee
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            line.push_str(&format!(", assignee {assignee}"));
        }
        if let Some(due) = task
            .due_at
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            line.push_str(&format!(", due {due}"));
        }
        line
    })
}

fn finding_lines(findings: &[Finding]) -> impl Iterator<Item = String> + '_ {
    findings.iter().map(|finding| {
        format!(
            "{} — {}, {}, source {}",
            finding.title, finding.severity, finding.status, finding.source
        )
    })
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
            scoring_method: "dread".into(),
            calculated_breakdown_json: r#"{"method":"dread","factors":[{"factor":"damage","value":6},{"factor":"reproducibility","value":5},{"factor":"exploitability","value":5},{"factor":"affected_users","value":5},{"factor":"discoverability","value":4}]}"#.into(),
            calculated_score: 25,
            override_breakdown_json: None,
            override_score: None,
            final_score: 25,
            override_reason: None,
            overridden_by: None,
            overridden_at: None,
            override_direction: None,
            original_scoring_method: None,
            original_breakdown_json: None,
            original_score: None,
            rescored_by: None,
            rescored_at: None,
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

    fn pending_candidate() -> ThreatCandidate {
        ThreatCandidate {
            id: "c1".into(),
            organization_id: "org".into(),
            model_id: "tm-1".into(),
            analysis_run_id: None,
            rule_id: "stride.disclosure-restricted-data".into(),
            rule_version: "1.0.0".into(),
            rule_pack_version: None,
            library_id: Some("restricted-data-exposure".into()),
            fingerprint: "fp".into(),
            title: "Restricted data on an internet-exposed element".into(),
            status: "candidate".into(),
            severity: "high".into(),
            confidence: 0.8,
            generated_by: "rule".into(),
            affected_element_ids_json: "[]".into(),
            evidence_json: r#"{"text":"Element handles restricted data and is internet exposed"}"#
                .into(),
            recommendations_json: r#"["Keep restricted data off internet-exposed components.","",42]"#.into(),
            explanation_json: r#"{"context":{"element":{"data":[{"name":"Customer PII","sensitivity":"restricted"}],"boundaries":[{"name":"Internet"}]}}}"#.into(),
            suppression_reason: None,
            suppression_expires_at: None,
            reviewed_by: None,
            reviewed_at: None,
            created_at: "now".into(),
            updated_at: "now".into(),
            taxonomy_json: "[]".into(),
            assignee: None,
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
            &[],
            None,
            "core@1.0.0+stride@1.0.0+attack@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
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
    fn technical_report_marks_an_expired_acceptance() {
        let mut model = model();
        let mut accepted = risk();
        accepted.status = "accepted".into();
        accepted.title = "Accepted with a past review date".into();
        model.security = Some(crate::canonical::SecurityExport {
            threats: vec![],
            scenarios: vec![],
            risks: vec![],
            controls: vec![],
            findings: None,
            remediations: None,
            evidence: None,
            references: None,
            candidates: None,
            rule_exceptions: None,
            treatments: Some(vec![crate::canonical::ExportedTreatment {
                id: "tr1".into(),
                risk_id: accepted.id.clone(),
                strategy: "accept".into(),
                status: "accepted".into(),
                notes: Some("window passed".into()),
                accept_expires_at: Some("2020-01-01".into()),
            }]),
            verifications: None,
            comments: None,
            requirements: None,
        });
        let body = render_technical(
            &model,
            &[],
            &[accepted],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "pack@1",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains(
                "Accepted with a past review date score=25 status=accepted (expired 2020-01-01)"
            ),
            "{body}"
        );
    }

    #[test]
    fn technical_report_lists_pending_candidates_with_inventory_citations() {
        let mut rejected = pending_candidate();
        rejected.status = "rejected".into();
        rejected.title = "dismissed noise".into();
        let body = render_technical(
            &model(),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[pending_candidate(), rejected],
            None,
            "stride@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(body.contains("## Candidates"), "{body}");
        assert!(
            body.contains("Restricted data on an internet-exposed element"),
            "{body}"
        );
        assert!(body.contains("stride.disclosure-restricted-data"), "{body}");
        assert!(
            body.contains("Element handles restricted data and is internet exposed"),
            "{body}"
        );
        assert!(body.contains("Customer PII (restricted)"), "{body}");
        assert!(body.contains("boundary Internet"), "{body}");
        assert!(
            body.contains("Keep restricted data off internet-exposed components."),
            "{body}"
        );
        assert!(!body.contains("dismissed noise"), "{body}");
    }

    #[test]
    fn explanation_citations_include_recorded_project_name() {
        let named =
            r#"{"context":{"model":{"project":{"id":"p1","name":" Payments "}},"element":{}}}"#;
        assert_eq!(
            explanation_citations(named),
            vec!["project Payments".to_string()]
        );
        let blank = r#"{"context":{"model":{"project":{"id":"p1","name":"  "}}}}"#;
        assert!(explanation_citations(blank).is_empty());
    }

    #[test]
    fn technical_report_cites_the_originating_candidate_for_formal_threats() {
        let mut linked = threat();
        linked.candidate_id = Some("c1".into());
        linked.title = "Restricted data exposure".into();
        let mut orphan = threat();
        orphan.id = "t-missing".into();
        orphan.candidate_id = Some("gone".into());
        orphan.title = "Orphan threat".into();
        let mut library = threat();
        library.id = "t-lib".into();
        library.title = "Library spoofing".into();
        library.generated_by = Some("library".into());
        library.library_id = Some("spoofing-entry".into());
        let body = render_technical(
            &model(),
            &[linked, orphan, library],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[pending_candidate()],
            None,
            "stride@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        let threats = body.split("## Candidates").next().unwrap_or(&body);
        assert!(threats.contains("Restricted data exposure"), "{threats}");
        assert!(threats.contains("Customer PII (restricted)"), "{threats}");
        assert!(
            threats.contains("Keep restricted data off internet-exposed components."),
            "{threats}"
        );
        let orphan_line = threats
            .lines()
            .find(|line| line.contains("Orphan threat"))
            .unwrap_or("");
        assert!(!orphan_line.contains("Customer PII"), "{orphan_line}");
        assert!(threats.contains("library spoofing-entry"), "{threats}");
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
            &[],
            &[],
            None,
            "web@1.0.0+api@1.0.0",
            ReportFormat::Markdown,
            None,
            None,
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
            &[],
            Some("run-1"),
            "core@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Html,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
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
            &[],
            None,
            "core@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(!body.contains("<svg"), "{body}");
        assert!(body.contains("Internet User"), "{body}");
    }

    #[test]
    fn technical_report_lists_set_flow_classification_and_cia() {
        let mut recorded = model();
        recorded.flows[0].properties =
            serde_json::json!({"classification": "restricted", "integrity": "high"});
        let body = render_technical(
            &recorded,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(body.contains("classification=restricted"), "{body}");
        assert!(body.contains("integrity=high"), "{body}");
        assert!(!body.contains("confidentiality="), "{body}");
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
            &[],
            None,
            "core@1.0.0",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &catalog,
            &[ReportVerification {
                implementation_id: "c1".into(),
                result: "pass".into(),
                notes: Some("Checked the login screenshot".into()),
            }],
            &[],
            &[],
            &[],
            &[],
            &[],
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
        assert!(body.contains("verification pass"), "{body}");
        assert!(body.contains("Checked the login screenshot"), "{body}");
    }

    #[test]
    fn technical_report_lists_scenarios_with_threat_actor_and_description() {
        let parent = threat();
        let linked = ThreatScenario {
            id: "s1".into(),
            organization_id: "org".into(),
            threat_id: parent.id.clone(),
            title: "Insider copies the token".into(),
            description: Some("A support operator exports a session.".into()),
            actor: Some("support operator".into()),
            created_at: "now".into(),
        };
        let dangling = ThreatScenario {
            id: "s2".into(),
            organization_id: "org".into(),
            threat_id: "missing-threat".into(),
            title: "Quiet path".into(),
            description: None,
            actor: Some("  ".into()),
            created_at: "now".into(),
        };
        let body = render_technical(
            &model(),
            &[parent],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[linked, dangling],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains(
                "Insider copies the token — threat Missing auth — actor support operator: A support operator exports a session."
            ),
            "{body}"
        );
        assert!(body.contains("Quiet path — threat missing"), "{body}");
        assert!(
            !body.contains("Quiet path — threat missing — actor"),
            "{body}"
        );
    }

    #[test]
    fn technical_report_cites_the_scenario_on_a_risk_line() {
        let mut scored = risk();
        scored.title = "Stolen session".into();
        scored.scenario_id = Some("s1".into());
        scored.final_score = 30;
        let scenario = ThreatScenario {
            id: "s1".into(),
            organization_id: "org".into(),
            threat_id: "t1".into(),
            title: "Insider copies the token".into(),
            description: None,
            actor: None,
            created_at: "now".into(),
        };
        let mut dangling = risk();
        dangling.id = "r2".into();
        dangling.title = "Orphan score".into();
        dangling.scenario_id = Some("gone".into());
        let body = render_technical(
            &model(),
            &[threat()],
            &[scored, dangling],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[scenario],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains(
                "Stolen session score=30 status=open — scenario Insider copies the token"
            ),
            "{body}"
        );
        assert!(
            body.contains("Orphan score score=25 status=open — scenario missing"),
            "{body}"
        );
    }

    #[test]
    fn a_rescored_risk_reports_the_total_it_was_first_scored_with() {
        // A reader comparing two releases has to be able to see that the current number was
        // reached from another one. The original prints on its own method's scale, like the
        // current total does.
        let mut rescored = risk();
        rescored.title = "Insider abuse".into();
        rescored.scoring_method = "cvss_31".into();
        rescored.calculated_breakdown_json = r#"{"method":"cvss_31","attack_vector":"network","attack_complexity":"low","privileges_required":"none","user_interaction":"none","scope":"unchanged","confidentiality":"high","integrity":"high","availability":"high"}"#.into();
        rescored.calculated_score = 98;
        rescored.final_score = 98;
        rescored.original_scoring_method = Some("dread".into());
        rescored.original_breakdown_json = Some(
            r#"{"method":"dread","factors":[{"factor":"damage","value":6},{"factor":"reproducibility","value":5},{"factor":"exploitability","value":5},{"factor":"affected_users","value":5},{"factor":"discoverability","value":5}]}"#
                .into(),
        );
        rescored.original_score = Some(26);
        let body = render_technical(
            &model(),
            &[threat()],
            &[rescored],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains("Insider abuse score=9.8 status=open"),
            "{body}"
        );
        assert!(body.contains("(first scored dread 26)"), "{body}");

        // A CVSS original prints in tenths too, so the note does not mix two scales.
        let mut cvss_first = risk();
        cvss_first.title = "Was CVSS".into();
        cvss_first.original_scoring_method = Some("cvss_31".into());
        cvss_first.original_score = Some(75);
        let body = render_technical(
            &model(),
            &[threat()],
            &[cvss_first],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(body.contains("(first scored cvss_31 7.5)"), "{body}");
    }

    #[test]
    fn a_cvss_risk_prints_its_published_base_score_rather_than_its_tenths() {
        // The stored total is tenths (98 = 9.8), and the report is for a reader: printing 98 would
        // report a score the method cannot produce.
        let mut cvss = risk();
        cvss.title = "Remote code execution".into();
        cvss.scoring_method = "cvss_31".into();
        cvss.calculated_breakdown_json = r#"{"method":"cvss_31","attack_vector":"network","attack_complexity":"low","privileges_required":"none","user_interaction":"none","scope":"unchanged","confidentiality":"high","integrity":"high","availability":"high"}"#.into();
        cvss.calculated_score = 98;
        cvss.final_score = 98;
        let body = render_technical(
            &model(),
            &[threat()],
            &[cvss.clone()],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains("Remote code execution score=9.8 status=open"),
            "{body}"
        );
        // The vector travels with the score: a reader with a CVSS calculator can reproduce the
        // number from it and cannot from the number alone.
        assert!(
            body.contains("— CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            "{body}"
        );
        assert!(
            !body.contains("score=98"),
            "the tenths total must not leak into the report: {body}"
        );

        // An override's vector is the one behind the final score, and a non-CVSS risk has none.
        let mut overridden = cvss.clone();
        overridden.override_breakdown_json = Some(
            r#"{"method":"cvss_31","attack_vector":"local","attack_complexity":"high","privileges_required":"high","user_interaction":"required","scope":"unchanged","confidentiality":"low","integrity":"low","availability":"low"}"#
                .into(),
        );
        overridden.override_score = Some(38);
        overridden.final_score = 38;
        let body = render_technical(
            &model(),
            &[threat()],
            &[overridden],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            body.contains("— CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
            "{body}"
        );
        assert!(!body.contains("AV:N/AC:L/PR:N/UI:N"), "{body}");

        let dread_body = render_technical(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            !dread_body.contains("CVSS:3.1"),
            "a DREAD risk has no vector to print: {dread_body}"
        );

        // The executive summary takes the same care with its top risks.
        let executive = render_executive(
            &model(),
            &[threat()],
            &[cvss],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            ReportFormat::Markdown,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(executive.contains("(score 9.8, critical)"), "{executive}");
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
            &[],
            &[],
            None,
            "core@1.0.0",
            ReportFormat::Html,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(body.contains("<svg"), "{body}");
        assert!(body.contains("Architecture"), "{body}");
    }

    #[test]
    fn reports_name_the_finding_behind_each_remediation_task() {
        let mut task = remediation();
        task.assignee = Some("secops".into());
        task.due_at = Some("2026-10-01".into());
        let technical = render_technical(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[finding()],
            &[],
            &[task.clone()],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            technical.contains(
                "[open] Remediate Missing auth — finding Missing auth, assignee secops, due 2026-10-01"
            ),
            "{technical}"
        );

        let mut orphan = remediation();
        orphan.finding_id = "gone".into();
        orphan.title = "Close the dangling task".into();
        let technical = render_technical(
            &model(),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[orphan.clone()],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            technical.contains("[open] Close the dangling task — finding missing"),
            "{technical}"
        );

        let empty = render_technical(
            &model(),
            &[],
            &[],
            &[],
            &[finding()],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        let remediation = empty.split("## Remediation").nth(1).unwrap_or("");
        assert!(remediation.contains("_None_"), "{empty}");
        assert!(!remediation.contains("Remediate Missing auth"), "{empty}");

        let executive = render_executive(
            &model(),
            &[threat()],
            &[risk()],
            &[],
            &[pending_candidate()],
            &[],
            &[finding()],
            &[task],
            None,
            "n/a",
            ReportFormat::Markdown,
            None,
            None,
            None,
        )
        .unwrap();
        let section = executive.split("## Remediation").nth(1).unwrap_or("");
        assert!(
            section.contains(
                "[open] Remediate Missing auth — finding Missing auth, assignee secops, due 2026-10-01"
            ),
            "{executive}"
        );
        assert!(!section.contains("formal threats"), "{executive}");
        assert!(
            !section.contains("candidates awaiting review"),
            "{executive}"
        );
    }

    #[test]
    fn executive_posture_rises_for_open_high_findings() {
        let mut low_risk = risk();
        low_risk.final_score = 4;
        low_risk.calculated_score = 4;
        let elevated = render_executive(
            &model(),
            &[],
            &[low_risk.clone()],
            &[],
            &[],
            &[],
            &[finding()],
            &[],
            None,
            "n/a",
            ReportFormat::Markdown,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            elevated.contains("Elevated — high findings remain open"),
            "{elevated}"
        );
        assert!(
            !elevated.contains("Acceptable pending remaining treatments"),
            "{elevated}"
        );
        // The report states the bar the verdict came from, so a reader is not left to infer it.
        assert!(elevated.contains("## Release Policy"), "{elevated}");
        assert!(
            elevated.contains(
                "Blocks risks at high or above, findings at high or above, no expired acceptance."
            ),
            "{elevated}"
        );

        let mut closed = finding();
        closed.status = "resolved".into();
        let settled = render_executive(
            &model(),
            &[],
            &[low_risk],
            &[],
            &[],
            &[],
            &[closed],
            &[],
            None,
            "n/a",
            ReportFormat::Markdown,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            settled.contains("Acceptable pending remaining treatments"),
            "{settled}"
        );

        let both = render_executive(
            &model(),
            &[],
            &[risk()],
            &[],
            &[],
            &[],
            &[finding()],
            &[],
            None,
            "n/a",
            ReportFormat::Markdown,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            both.contains("Elevated — high risks and findings remain open"),
            "{both}"
        );
    }

    #[test]
    fn technical_report_includes_reasoned_attack_paths() {
        let model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        let body = render_technical(
            &model,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            "n/a",
            "DREAD@1.0.0",
            ReportFormat::Markdown,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(body.contains("## Attack paths"), "{body}");
        assert!(
            body.contains("T1190") || body.to_lowercase().contains("internet"),
            "expected a reasoned path citation, got: {body}"
        );
    }
}
