//! Release gate: one policy evaluation the API, the CLI and the reports all share.
//!
//! The platform already judged posture, but only as report prose: `render_executive` counted
//! open high risks and open high findings inline and rendered a sentence. Nothing could act on
//! it, and a second caller would have had to re-implement the same rule. This module owns the
//! judgement, so "may this ship?" has exactly one answer.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Closing statuses that mean "this is no longer open work".
const RISK_CLOSED: &[&str] = &[
    "mitigated",
    "verified",
    "accepted",
    "false_positive",
    "rejected",
];
const FINDING_OPEN: &[&str] = &["open", "in_progress"];

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// `max` stands in for "and every level above".
fn rank(level: &str) -> Option<usize> {
    SEVERITIES.iter().position(|item| *item == level)
}

/// One risk, reduced to what the gate needs. `level` is the band from the active risk model.
#[derive(Debug, Clone)]
pub struct GateRisk {
    pub id: String,
    pub title: String,
    pub status: String,
    pub final_score: i64,
    pub level: String,
    /// Review date of this risk's latest `accept` treatment, when one was recorded.
    pub accept_expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GateFinding {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
}

/// One threat candidate, reduced to what the gate needs. A candidate still waiting for a
/// reviewer is not a settled decision: the rule raised it, and nobody has accepted, rejected,
/// or suppressed it yet.
#[derive(Debug, Clone)]
pub struct GateCandidate {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    /// Shelf life of a suppression. Once it has passed the candidate is pending review again.
    pub suppression_expires_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GateControl {
    pub id: String,
    pub control_id: String,
    pub status: String,
}

/// The gate's policy. Every field has a default, so a caller can ask "may this ship?" with no
/// configuration and still get a conservative answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GatePolicy {
    /// Fail levels at or above this severity: `risk` for the score band (or the numeric score).
    /// `level` names the lowest band that counts as a blocker.
    #[serde(default = "default_level")]
    pub fail_on_level: String,
    /// A numeric score at or above this also blocks. `None` — the default — leaves the decision to
    /// the band alone: DREAD totals run 5..50, so a fixed number cannot be the primary control
    /// across scoring models. Callers that want a numeric floor pass one explicitly.
    #[serde(default)]
    pub fail_on_risk_score: Option<i64>,
    /// Fail findings at or above this severity.
    #[serde(default = "default_finding_severity")]
    pub fail_on_finding_severity: String,
    /// Require every control implementation to be `verified`.
    #[serde(default)]
    pub require_controls_verified: bool,
    /// Fail an acceptance whose review date has passed: an expired acceptance is an
    /// unreviewed risk, not a settled one.
    #[serde(default = "default_true")]
    pub fail_on_expired_acceptance: bool,
}

fn default_true() -> bool {
    true
}

fn default_level() -> String {
    "high".into()
}

fn default_finding_severity() -> String {
    "high".into()
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            fail_on_level: default_level(),
            fail_on_risk_score: None,
            fail_on_finding_severity: default_finding_severity(),
            require_controls_verified: false,
            fail_on_expired_acceptance: true,
        }
    }
}

impl GatePolicy {
    /// Rejects a policy that names a severity the platform does not have, so a typo cannot make
    /// the gate silently pass everything.
    pub fn validate(&self) -> Result<(), String> {
        if rank(&self.fail_on_level).is_none() {
            return Err(format!(
                "fail_on_level must be one of {}",
                SEVERITIES.join(", ")
            ));
        }
        if rank(&self.fail_on_finding_severity).is_none() {
            return Err(format!(
                "fail_on_finding_severity must be one of {}",
                SEVERITIES.join(", ")
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct GateBlocker {
    /// Stable machine-readable reason: `open_high_risk`, `open_high_finding`,
    /// `unverified_control`, `expired_acceptance`.
    pub code: String,
    /// The id of the record that causes the blocker, in the table its code names: a risk for
    /// `open_high_risk` and `expired_acceptance`, a finding for `open_high_finding`, a control
    /// implementation for `unverified_control`. An interface can open it directly rather than
    /// looking it up by title.
    pub subject_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GateDecision {
    pub allowed: bool,
    pub posture: String,
    /// The counts the posture sentence is derived from, so a report does not have to re-count.
    pub open_high_risks: usize,
    pub open_high_findings: usize,
    pub policy: GatePolicy,
    pub blockers: Vec<GateBlocker>,
}

/// The policy evaluation, with no I/O: the caller supplies the records it already loaded and
/// today's date (`YYYY-MM-DD`), so an expired acceptance is a plain comparison.
pub fn evaluate(
    policy: &GatePolicy,
    risks: &[GateRisk],
    findings: &[GateFinding],
    controls: &[GateControl],
    today: &str,
) -> GateDecision {
    let mut blockers: Vec<GateBlocker> = Vec::new();

    for risk in risks {
        // An acceptance past its review date is open work again, whatever its score now reads
        // as -- so this is checked before the "settled" statuses skip the risk.
        if policy.fail_on_expired_acceptance && acceptance_is_expired(risk, today) {
            blockers.push(GateBlocker {
                code: "expired_acceptance".into(),
                subject_id: risk.id.clone(),
                detail: format!(
                    "risk `{}` was accepted until {}, which has passed",
                    risk.title,
                    risk.accept_expires_at.as_deref().unwrap_or("")
                ),
            });
            continue;
        }
        if RISK_CLOSED.contains(&risk.status.as_str()) {
            continue;
        }
        let by_band = rank(&risk.level)
            .zip(rank(&policy.fail_on_level))
            .is_some_and(|(actual, threshold)| actual >= threshold);
        let by_score = policy
            .fail_on_risk_score
            .is_some_and(|threshold| risk.final_score >= threshold);
        if by_band || by_score {
            blockers.push(GateBlocker {
                code: "open_high_risk".into(),
                subject_id: risk.id.clone(),
                detail: format!(
                    "risk `{}` is {} with score {} ({})",
                    risk.title, risk.status, risk.final_score, risk.level
                ),
            });
        }
    }

    for finding in findings {
        if !FINDING_OPEN.contains(&finding.status.as_str()) {
            continue;
        }
        let failing = rank(&finding.severity)
            .zip(rank(&policy.fail_on_finding_severity))
            .is_some_and(|(actual, threshold)| actual >= threshold);
        if !failing {
            continue;
        }
        blockers.push(GateBlocker {
            code: "open_high_finding".into(),
            subject_id: finding.id.clone(),
            detail: format!(
                "finding `{}` is {} ({})",
                finding.title, finding.status, finding.severity
            ),
        });
    }

    if policy.require_controls_verified {
        for control in controls {
            if control.status == "verified" || control.status == "not_applicable" {
                continue;
            }
            blockers.push(GateBlocker {
                code: "unverified_control".into(),
                subject_id: control.id.clone(),
                detail: format!(
                    "control `{}` is {} and must be verified before release",
                    control.control_id, control.status
                ),
            });
        }
    }

    // An acceptance past its review date is open work again, so a high or critical one counts
    // here exactly as an open high risk does.
    let expired_open =
        |risk: &GateRisk| policy.fail_on_expired_acceptance && acceptance_is_expired(risk, today);
    let open_high_risks = risks
        .iter()
        .filter(|risk| {
            (!RISK_CLOSED.contains(&risk.status.as_str()) || expired_open(risk))
                && rank(&risk.level).is_some_and(|level| level >= rank("high").unwrap_or(0))
        })
        .count();
    let expired_acceptances = risks.iter().filter(|risk| expired_open(risk)).count();
    let open_high_findings = open_high_findings(findings).len();
    let mut posture =
        posture_with_expired(open_high_risks, open_high_findings, expired_acceptances);
    // The posture counts open risks and findings at `high` or above, the default bar. A policy
    // stricter than the defaults can block on a medium risk, a medium finding, a score floor, or
    // an unverified control while those counts are zero, and the posture must not call the model
    // acceptable while the gate blocks release.
    if !blockers.is_empty() && posture.starts_with("Acceptable") {
        posture = posture_for_blockers(&blockers);
    }
    GateDecision {
        allowed: blockers.is_empty(),
        posture,
        open_high_risks,
        open_high_findings,
        policy: policy.clone(),
        blockers,
    }
}

/// The release decision including candidate review. A candidate at or above `fail_on_level`
/// that is still waiting for review blocks release, the same bar an open risk of that band
/// has to clear: publishing while a high candidate has had no human decision would ship a
/// threat nobody judged. `now` is the RFC3339 UTC instant used for timestamp suppressions.
pub fn evaluate_with_candidates(
    policy: &GatePolicy,
    risks: &[GateRisk],
    findings: &[GateFinding],
    controls: &[GateControl],
    candidates: &[GateCandidate],
    today: &str,
    now: &str,
) -> GateDecision {
    let mut decision = evaluate(policy, risks, findings, controls, today);
    let mut pending = 0usize;
    for candidate in candidates {
        if !candidate_awaits_review(candidate, today, now) {
            continue;
        }
        let failing = rank(&candidate.severity)
            .zip(rank(&policy.fail_on_level))
            .is_some_and(|(actual, threshold)| actual >= threshold);
        if !failing {
            continue;
        }
        pending += 1;
        let detail = if candidate.status == "suppressed" {
            format!(
                "candidate `{}` is {} and its suppression expired on {}, so it awaits review again",
                candidate.title,
                candidate.severity,
                candidate.suppression_expires_at.as_deref().unwrap_or("")
            )
        } else {
            format!(
                "candidate `{}` is {} and still awaits review",
                candidate.title, candidate.severity
            )
        };
        decision.blockers.push(GateBlocker {
            code: "pending_candidate".into(),
            subject_id: candidate.id.clone(),
            detail,
        });
    }
    if pending > 0 {
        decision.allowed = false;
        // The posture must not call the model acceptable while review is unfinished.
        if decision.posture.starts_with("Acceptable") {
            decision.posture = "Elevated — threat candidates await review".into();
        }
    }
    decision
}

/// A candidate awaits review while its status is `candidate`, or while it is `suppressed` and
/// that suppression's expiry has passed. Mirrors the pending-candidate rule the Review tab,
/// the Candidates queue, and dashboard `open_candidates` use.
fn candidate_awaits_review(candidate: &GateCandidate, today: &str, now: &str) -> bool {
    if candidate.status == "candidate" {
        return true;
    }
    if candidate.status != "suppressed" {
        return false;
    }
    suppression_has_expired(candidate.suppression_expires_at.as_deref(), today, now)
}

/// Same rule as the candidate review surfaces: a blank expiry never lapses, a `YYYY-MM-DD`
/// expiry lasts through that day, and an RFC3339 timestamp lapses once it is at or before now.
fn suppression_has_expired(expires_at: Option<&str>, today: &str, now: &str) -> bool {
    let Some(raw) = expires_at.map(str::trim).filter(|value| !value.is_empty()) else {
        return false;
    };
    if raw.len() == 10 {
        return raw < today;
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw) {
        let normalized = parsed
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        return normalized.as_str() <= now;
    }
    raw <= now
}

/// An acceptance is expired once its review date is before today. `YYYY-MM-DD` compares
/// correctly as a string, and a blank or absent date means the acceptance never expires.
pub fn acceptance_is_expired(risk: &GateRisk, today: &str) -> bool {
    if risk.status != "accepted" {
        return false;
    }
    let Some(expires_at) = risk.accept_expires_at.as_deref().map(str::trim) else {
        return false;
    };
    if expires_at.is_empty() {
        return false;
    }
    expires_at < today
}

/// The sentence the executive report already printed, derived from the same counts the gate uses.
pub fn posture_label(open_high_risks: usize, open_high_findings: usize) -> String {
    match (open_high_risks > 0, open_high_findings > 0) {
        (true, true) => "Elevated — high risks and findings remain open".into(),
        (true, false) => "Elevated — high risks remain open".into(),
        (false, true) => "Elevated — high findings remain open".into(),
        (false, false) => "Acceptable pending remaining treatments".into(),
    }
}

/// The policy in one sentence, so a report can state the bar its posture was judged by instead of
/// leaving a reader to infer it from the verdict. The wording mirrors the workspace's own summary,
/// so the platform says the same thing in both places.
pub fn policy_summary(policy: &GatePolicy) -> String {
    let mut parts = vec![format!("risks at {} or above", policy.fail_on_level)];
    if let Some(score) = policy.fail_on_risk_score {
        parts.push(format!("or scoring {score}+"));
    }
    parts.push(format!(
        "findings at {} or above",
        policy.fail_on_finding_severity
    ));
    if policy.require_controls_verified {
        parts.push("every control verified".into());
    }
    if policy.fail_on_expired_acceptance {
        parts.push("no expired acceptance".into());
    }
    format!("Blocks {}.", parts.join(", "))
}

/// The posture sentence, counting expired acceptances as the open work the gate blocks on.
/// A high or critical expired acceptance is already inside `open_high_risks`; a lower one still
/// blocks release, so the posture must not call the model acceptable either.
pub fn posture_with_expired(
    open_high_risks: usize,
    open_high_findings: usize,
    expired_acceptances: usize,
) -> String {
    if expired_acceptances == 0 || open_high_risks > 0 {
        return posture_label(open_high_risks, open_high_findings);
    }
    if open_high_findings > 0 {
        "Elevated — expired acceptances and high findings remain open".into()
    } else {
        "Elevated — expired acceptances remain open".into()
    }
}

/// The posture for a model the gate blocks while the high-or-above counts leave it acceptable:
/// the blockers come from a bar stricter than the defaults, so the sentence names the kind of
/// blocking work instead of calling it high.
fn posture_for_blockers(blockers: &[GateBlocker]) -> String {
    let risks = blockers
        .iter()
        .any(|blocker| blocker.code == "open_high_risk");
    let findings = blockers
        .iter()
        .any(|blocker| blocker.code == "open_high_finding");
    let controls = blockers
        .iter()
        .any(|blocker| blocker.code == "unverified_control");
    let work = match (risks, findings) {
        (true, true) => Some("risks and findings that block release remain open"),
        (true, false) => Some("risks that block release remain open"),
        (false, true) => Some("findings that block release remain open"),
        (false, false) => None,
    };
    match (work, controls) {
        (Some(work), true) => format!("Elevated — {work} and controls remain unverified"),
        (Some(work), false) => format!("Elevated — {work}"),
        (None, true) => "Elevated — controls remain unverified".into(),
        (None, false) => "Elevated — release blockers remain".into(),
    }
}

/// Open risks whose band is `high` or above, ranked so a caller can report the worst first.
pub fn open_high_risks(risks: &[GateRisk]) -> Vec<&GateRisk> {
    risks
        .iter()
        .filter(|risk| {
            !RISK_CLOSED.contains(&risk.status.as_str())
                && rank(&risk.level).is_some_and(|level| level >= rank("high").unwrap_or(0))
        })
        .collect()
}

pub fn open_high_findings(findings: &[GateFinding]) -> Vec<&GateFinding> {
    findings
        .iter()
        .filter(|finding| {
            FINDING_OPEN.contains(&finding.status.as_str())
                && rank(&finding.severity).is_some_and(|level| level >= rank("high").unwrap_or(0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn risk(id: &str, level: &str, score: i64, status: &str) -> GateRisk {
        GateRisk {
            id: id.into(),
            title: format!("risk {id}"),
            status: status.into(),
            final_score: score,
            level: level.into(),
            accept_expires_at: None,
        }
    }

    fn finding(id: &str, severity: &str, status: &str) -> GateFinding {
        GateFinding {
            id: id.into(),
            title: format!("finding {id}"),
            status: status.into(),
            severity: severity.into(),
        }
    }

    fn control(id: &str, status: &str) -> GateControl {
        GateControl {
            id: id.into(),
            control_id: format!("control-{id}"),
            status: status.into(),
        }
    }

    /// Every case below runs on the same date except the expiry ones, which set their own.
    const TODAY: &str = "2026-06-30";

    #[test]
    fn a_clean_model_passes_with_the_default_policy() {
        let decision = evaluate(&GatePolicy::default(), &[], &[], &[], TODAY);
        assert!(decision.allowed);
        assert!(decision.blockers.is_empty());
        assert_eq!(decision.posture, "Acceptable pending remaining treatments");
    }

    #[test]
    fn the_policy_reads_as_one_sentence() {
        // The report states the bar it judged by, so a reader is not left to infer it from the
        // verdict.
        assert_eq!(
            policy_summary(&GatePolicy::default()),
            "Blocks risks at high or above, findings at high or above, no expired acceptance."
        );
        assert_eq!(
            policy_summary(&GatePolicy {
                fail_on_level: "medium".into(),
                fail_on_risk_score: Some(12),
                fail_on_finding_severity: "critical".into(),
                require_controls_verified: true,
                fail_on_expired_acceptance: false,
            }),
            "Blocks risks at medium or above, or scoring 12+, findings at critical or above, every control verified."
        );
    }

    #[test]
    fn an_open_high_risk_blocks_release() {
        let decision = evaluate(
            &GatePolicy::default(),
            &[risk("r1", "high", 16, "open")],
            &[],
            &[],
            TODAY,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.blockers.len(), 1);
        assert_eq!(decision.blockers[0].code, "open_high_risk");
        assert_eq!(decision.blockers[0].subject_id, "r1");
    }

    #[test]
    fn a_settled_high_risk_does_not_block() {
        for status in [
            "accepted",
            "mitigated",
            "verified",
            "false_positive",
            "rejected",
        ] {
            let decision = evaluate(
                &GatePolicy::default(),
                &[risk("r1", "high", 16, status)],
                &[],
                &[],
                TODAY,
            );
            assert!(decision.allowed, "{status} should not block");
        }
    }

    #[test]
    fn a_medium_risk_passes_the_default_policy_but_fails_a_stricter_one() {
        let medium = [risk("r1", "medium", 9, "open")];
        assert!(evaluate(&GatePolicy::default(), &medium, &[], &[], TODAY).allowed);
        let strict = GatePolicy {
            fail_on_level: "medium".into(),
            ..GatePolicy::default()
        };
        let decision = evaluate(&strict, &medium, &[], &[], TODAY);
        assert!(!decision.allowed);
        assert_eq!(decision.blockers[0].code, "open_high_risk");
    }

    #[test]
    fn a_bands_label_blocks_even_when_the_total_would_pass_a_numeric_floor() {
        // A model's own ladder labels this 31 critical; the gate has to honor the band, which is
        // the method-independent control, rather than only counting the number.
        let decision = evaluate(
            &GatePolicy::default(),
            &[risk("r1", "critical", 31, "open")],
            &[],
            &[],
            TODAY,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.blockers[0].code, "open_high_risk");
    }

    #[test]
    fn open_high_findings_block_and_closed_ones_do_not() {
        let decision = evaluate(
            &GatePolicy::default(),
            &[],
            &[
                finding("f1", "critical", "open"),
                finding("f2", "high", "resolved"),
            ],
            &[],
            TODAY,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.blockers.len(), 1);
        assert_eq!(decision.blockers[0].subject_id, "f1");
        assert_eq!(decision.blockers[0].code, "open_high_finding");
    }

    #[test]
    fn the_finding_threshold_is_configurable() {
        let findings = [finding("f1", "medium", "open")];
        assert!(evaluate(&GatePolicy::default(), &[], &findings, &[], TODAY).allowed);
        let strict = GatePolicy {
            fail_on_finding_severity: "medium".into(),
            ..GatePolicy::default()
        };
        assert!(!evaluate(&strict, &[], &findings, &[], TODAY).allowed);
    }

    #[test]
    fn requiring_verified_controls_blocks_every_unfinished_control() {
        let relaxed = GatePolicy::default();
        let controls = [
            control("c1", "implemented"),
            control("c2", "not_implemented"),
            control("c3", "verified"),
            control("c4", "not_applicable"),
        ];
        assert!(evaluate(&relaxed, &[], &[], &controls, TODAY).allowed);

        let strict = GatePolicy {
            require_controls_verified: true,
            ..GatePolicy::default()
        };
        let decision = evaluate(&strict, &[], &[], &controls, TODAY);
        assert_eq!(decision.blockers.len(), 2);
        assert!(decision
            .blockers
            .iter()
            .all(|blocker| blocker.code == "unverified_control"));
    }

    #[test]
    fn an_expired_acceptance_is_open_work_again() {
        let mut expired = risk("r1", "low", 3, "accepted");
        expired.accept_expires_at = Some("2026-01-31".into());
        let decision = evaluate(&GatePolicy::default(), &[expired], &[], &[], TODAY);
        assert!(!decision.allowed);
        assert_eq!(decision.blockers[0].code, "expired_acceptance");
        assert_eq!(decision.blockers[0].subject_id, "r1");
    }

    #[test]
    fn a_future_or_absent_acceptance_date_does_not_block_and_expiry_can_be_switched_off() {
        let mut future = risk("r1", "low", 3, "accepted");
        future.accept_expires_at = Some("2026-12-31".into());
        assert!(evaluate(&GatePolicy::default(), &[future.clone()], &[], &[], TODAY).allowed);

        let never = risk("r2", "low", 3, "accepted");
        assert!(evaluate(&GatePolicy::default(), &[never], &[], &[], TODAY).allowed);

        let relaxed = GatePolicy {
            fail_on_expired_acceptance: false,
            ..GatePolicy::default()
        };
        let mut expired = risk("r3", "low", 3, "accepted");
        expired.accept_expires_at = Some("2026-01-31".into());
        assert!(evaluate(&relaxed, &[expired], &[], &[], TODAY).allowed);

        // Expiry only applies to an accepted risk; a stray date on an open one is inert.
        let mut open = risk("r4", "low", 3, "open");
        open.accept_expires_at = Some("2026-01-31".into());
        assert!(evaluate(&GatePolicy::default(), &[open], &[], &[], TODAY).allowed);
    }

    #[test]
    fn every_blocker_is_reported_not_just_the_first() {
        let decision = evaluate(
            &GatePolicy::default(),
            &[
                risk("r1", "high", 16, "open"),
                risk("r2", "critical", 25, "open"),
            ],
            &[finding("f1", "high", "open")],
            &[],
            TODAY,
        );
        assert_eq!(decision.blockers.len(), 3);
        let ids: Vec<&str> = decision
            .blockers
            .iter()
            .map(|blocker| blocker.subject_id.as_str())
            .collect();
        assert!(ids.contains(&"r1"));
        assert!(ids.contains(&"r2"));
        assert!(ids.contains(&"f1"));
    }

    #[test]
    fn posture_reads_the_same_counts_the_gate_blocks_on() {
        let risks = [risk("r1", "high", 16, "open"), risk("r2", "low", 3, "open")];
        let findings = [finding("f1", "high", "open")];
        let decision = evaluate(&GatePolicy::default(), &risks, &findings, &[], TODAY);
        assert_eq!(
            decision.posture,
            "Elevated — high risks and findings remain open"
        );
        assert_eq!(decision.open_high_risks, 1);
        assert_eq!(decision.open_high_findings, 1);
        assert_eq!(posture_label(1, 1), decision.posture);
        assert_eq!(
            posture_label(0, 0),
            "Acceptable pending remaining treatments"
        );
    }

    #[test]
    fn posture_is_not_acceptable_when_a_stricter_policy_blocks() {
        let medium = GatePolicy {
            fail_on_level: "medium".into(),
            fail_on_finding_severity: "medium".into(),
            ..GatePolicy::default()
        };
        let decision = evaluate(
            &medium,
            &[risk("r1", "medium", 20, "open")],
            &[finding("f1", "medium", "open")],
            &[],
            TODAY,
        );
        assert!(!decision.allowed);
        assert_eq!(
            decision.posture,
            "Elevated — risks and findings that block release remain open"
        );
        // The high-or-above counts behind the report's overview do not change.
        assert_eq!(decision.open_high_risks, 0);
        assert_eq!(decision.open_high_findings, 0);

        let findings_only = evaluate(&medium, &[], &[finding("f1", "medium", "open")], &[], TODAY);
        assert_eq!(
            findings_only.posture,
            "Elevated — findings that block release remain open"
        );

        let score_floor = GatePolicy {
            fail_on_risk_score: Some(12),
            ..GatePolicy::default()
        };
        let scored = evaluate(
            &score_floor,
            &[risk("r1", "medium", 20, "open")],
            &[],
            &[],
            TODAY,
        );
        assert!(!scored.allowed);
        assert_eq!(
            scored.posture,
            "Elevated — risks that block release remain open"
        );

        let verified = GatePolicy {
            require_controls_verified: true,
            ..GatePolicy::default()
        };
        let controls = evaluate(&verified, &[], &[], &[control("c1", "implemented")], TODAY);
        assert!(!controls.allowed);
        assert_eq!(controls.posture, "Elevated — controls remain unverified");

        let both = GatePolicy {
            fail_on_level: "medium".into(),
            require_controls_verified: true,
            ..GatePolicy::default()
        };
        let mixed = evaluate(
            &both,
            &[risk("r1", "medium", 20, "open")],
            &[],
            &[control("c1", "not_implemented")],
            TODAY,
        );
        assert_eq!(
            mixed.posture,
            "Elevated — risks that block release remain open and controls remain unverified"
        );

        // A stricter policy with nothing blocking still reads acceptable, and a medium risk
        // under the default policy stays acceptable because it does not block.
        assert_eq!(
            evaluate(&verified, &[], &[], &[control("c2", "verified")], TODAY).posture,
            "Acceptable pending remaining treatments"
        );
        assert_eq!(
            evaluate(
                &GatePolicy::default(),
                &[risk("r1", "medium", 20, "open")],
                &[],
                &[],
                TODAY
            )
            .posture,
            "Acceptable pending remaining treatments"
        );
    }

    #[test]
    fn a_policy_naming_an_unknown_severity_is_rejected() {
        let bad = GatePolicy {
            fail_on_finding_severity: "super-high".into(),
            ..GatePolicy::default()
        };
        assert!(bad.validate().is_err());
        assert!(GatePolicy::default().validate().is_ok());
    }
}
