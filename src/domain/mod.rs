use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use std::collections::HashSet;
use utoipa::ToSchema;

use crate::error::{AppError, AppResult};

pub fn now() -> DateTime<Utc> {
    Utc::now()
}

pub fn now_str() -> String {
    now().to_rfc3339()
}

fn default_empty_json_array() -> String {
    "[]".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct OrganizationSettings {
    pub organization_id: String,
    pub audit_routine_days: i64,
    pub reports_days: i64,
    pub jobs_days: i64,
    pub analysis_runs_days: i64,
    pub updated_by: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct TenantCtx {
    pub organization_id: String,
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub permissions: HashSet<String>,
    pub request_id: String,
}

impl TenantCtx {
    pub fn has(&self, permission: Permission) -> bool {
        self.role == "owner"
            || self.permissions.contains(Permission::Admin.key())
            || self.permissions.contains(permission.key())
    }

    pub fn require(&self, permission: Permission) -> AppResult<()> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct User {
    pub id: String,
    pub organization_id: String,
    pub email: String,
    pub display_name: String,
    pub role_id: String,
    pub status: String,
    pub email_verified_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuthUser {
    pub id: String,
    pub organization_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub email_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Project {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub description: Option<String>,
    pub status: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ThreatModel {
    pub id: String,
    pub organization_id: String,
    pub project_id: String,
    pub name: String,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub status: String,
    pub architecture_locked: crate::db_bool::DbBool,
    pub tags_json: String,
    pub profile: Option<String>,
    #[serde(
        rename = "analysis_policy",
        serialize_with = "serialize_analysis_policy",
        deserialize_with = "deserialize_analysis_policy"
    )]
    pub analysis_policy_json: String,
    /// Who approved the model, and when. Recorded on the `in_review -> approved` transition so
    /// the decision has an owner instead of only a status string.
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AnalysisPolicy {
    #[serde(default)]
    pub on_save: bool,
    #[serde(default)]
    pub on_publish: bool,
    #[serde(default)]
    pub schedule_hours: Option<i64>,
}

impl AnalysisPolicy {
    pub fn from_json(raw: &str) -> Self {
        serde_json::from_str(raw).unwrap_or_default()
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn enables(&self, trigger: &str) -> bool {
        match trigger {
            "save" => self.on_save,
            "publish" => self.on_publish,
            "scheduled" => self.schedule_hours.is_some(),
            _ => false,
        }
    }
}

fn serialize_analysis_policy<S: Serializer>(raw: &str, serializer: S) -> Result<S::Ok, S::Error> {
    AnalysisPolicy::from_json(raw).serialize(serializer)
}

fn deserialize_analysis_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let policy = AnalysisPolicy::deserialize(deserializer)?;
    policy.to_json().map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ArchitectureElement {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub r#type: String,
    pub subtype: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub position_x: f64,
    pub position_y: f64,
    pub width: f64,
    pub height: f64,
    pub tags_json: String,
    pub properties_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct DataFlow {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub name: Option<String>,
    pub source_id: String,
    pub target_id: String,
    pub protocol: Option<String>,
    pub authentication_json: String,
    pub encryption_json: String,
    pub data_ids_json: String,
    pub crosses_trust_boundary: crate::db_bool::DbBool,
    pub properties_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct TrustBoundary {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub position_x: f64,
    pub position_y: f64,
    pub width: f64,
    pub height: f64,
    pub properties_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Architecture {
    pub elements: Vec<ArchitectureElement>,
    pub flows: Vec<DataFlow>,
    pub boundaries: Vec<TrustBoundary>,
    pub memberships: Vec<BoundaryMembership>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct BoundaryMembership {
    pub boundary_id: String,
    pub element_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ThreatCandidate {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub analysis_run_id: Option<String>,
    pub rule_id: String,
    pub rule_version: String,
    pub rule_pack_version: Option<String>,
    pub library_id: Option<String>,
    pub fingerprint: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub confidence: f64,
    pub generated_by: String,
    pub affected_element_ids_json: String,
    pub evidence_json: String,
    pub recommendations_json: String,
    pub explanation_json: String,
    pub suppression_reason: Option<String>,
    pub suppression_expires_at: Option<String>,
    pub reviewed_by: Option<String>,
    pub reviewed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default = "default_empty_json_array")]
    pub taxonomy_json: String,
    #[serde(default)]
    pub assignee: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Threat {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub candidate_id: Option<String>,
    pub library_id: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub status: String,
    pub severity: String,
    pub stride: Option<String>,
    pub generated_by: Option<String>,
    pub confidence: Option<f64>,
    pub affected_element_ids_json: String,
    pub evidence_ids_json: String,
    #[serde(default)]
    pub taxonomy_json: String,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct TaxonomyItem {
    pub id: String,
    pub organization_id: Option<String>,
    pub scheme: String,
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub item_kind: Option<String>,
    #[serde(default)]
    pub parent_key: Option<String>,
    #[serde(default)]
    pub short_name: Option<String>,
    #[serde(default)]
    pub tactics_json: Option<String>,
    #[serde(default)]
    pub revoked: crate::db_bool::DbBool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct TaxonomyMapping {
    pub scheme: String,
    pub key: String,
}

pub fn merge_taxonomy(
    library: &[TaxonomyMapping],
    rule: &[TaxonomyMapping],
) -> Vec<TaxonomyMapping> {
    let mut out = Vec::new();
    for mapping in library.iter().chain(rule) {
        if !out.iter().any(|existing: &TaxonomyMapping| {
            existing.scheme == mapping.scheme && existing.key == mapping.key
        }) {
            out.push(mapping.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct AttackCatalogMeta {
    pub spec_version: String,
    pub domain: String,
    pub source: String,
    pub tactic_count: i64,
    pub technique_count: i64,
    pub imported_at: String,
    pub imported_by: Option<String>,
    pub source_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AttackCoverageTechnique {
    pub key: String,
    pub name: String,
    pub revoked: bool,
    pub status: String,
    pub candidate_ids: Vec<String>,
    pub threat_ids: Vec<String>,
    pub subtechniques: Vec<AttackCoverageTechnique>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AttackCoverageTactic {
    pub key: String,
    pub short_name: String,
    pub name: String,
    pub techniques: Vec<AttackCoverageTechnique>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct AttackCoverage {
    pub spec_version: String,
    pub domain: String,
    pub tactics: Vec<AttackCoverageTactic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ThreatScenario {
    pub id: String,
    pub organization_id: String,
    pub threat_id: String,
    pub title: String,
    pub description: Option<String>,
    pub actor: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Risk {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub threat_id: Option<String>,
    pub scenario_id: Option<String>,
    pub title: String,
    pub status: String,
    /// Which scoring method produced this risk's numbers: `dread`, `cvss_31`, or `matrix`.
    pub scoring_method: String,
    /// The breakdown the score was calculated from, as a JSON object tagged with its method (five
    /// DREAD factors, the eight CVSS base metrics, or the two matrix axes). Mutating this column
    /// would rewrite history, so it is written once and only read afterwards.
    pub calculated_breakdown_json: String,
    /// The total in the method's own units. A CVSS risk's total is the published base score in
    /// tenths (`98` is `9.8`); DREAD and matrix totals are the integers they always were.
    pub calculated_score: i64,
    /// The analyst's own breakdown, when the calculated one was overridden.
    pub override_breakdown_json: Option<String>,
    /// The override's total, on the same scale as `calculated_score`.
    pub override_score: Option<i64>,
    /// The total the ladder reads: the override's when there is one, otherwise the calculated one.
    pub final_score: i64,
    /// The method the risk was first scored with, set only once it has been re-scored: `null`
    /// means these numbers are still the first ones, so `calculated_*` is the original.
    pub original_scoring_method: Option<String>,
    /// The breakdown behind `original_score`.
    pub original_breakdown_json: Option<String>,
    /// The total the risk was first scored with, kept when a re-score overwrites `calculated_*`.
    pub original_score: Option<i64>,
    /// Who last re-scored the risk, and when, so a reader can tell a reviewed figure from a first
    /// pass without consulting the audit log.
    pub rescored_by: Option<String>,
    pub rescored_at: Option<String>,
    pub override_reason: Option<String>,
    pub overridden_by: Option<String>,
    pub overridden_at: Option<String>,
    /// `up` when the override raised the score, `down` when it lowered it. A downgrade is the
    /// one override that needs a justification, so the direction is recorded rather than inferred.
    pub override_direction: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// A risk plus the level its `final_score` reads as under the active risk model, and the parsed
/// breakdown behind that score.
///
/// The level is computed on read instead of stored, so re-pointing an organization at another
/// risk model re-labels every existing risk instead of leaving stale bands behind. The breakdown
/// is stored: it is the input the score came from, not a derived label.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RiskView {
    #[serde(flatten)]
    pub risk: Risk,
    pub level: String,
    /// The scoring method in force when the risk was scored, which is the method its breakdown is
    /// in. It is not necessarily the organization's current default.
    pub scoring_method: crate::engines::risk::RiskMethod,
    pub breakdown: crate::engines::risk::RiskBreakdown,
    /// The canonical vector string of a CVSS breakdown. Derived on read from the stored metrics,
    /// and absent for the other methods.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    /// Review date on the latest treatment recorded for the risk, so the model Risks tab can say
    /// when an accepted risk's acceptance has expired. `None` means the acceptance never expires.
    #[serde(default)]
    pub accept_expires_at: Option<String>,
}

impl RiskView {
    pub fn new(
        risk: Risk,
        level: String,
        scoring_method: crate::engines::risk::RiskMethod,
        breakdown: crate::engines::risk::RiskBreakdown,
    ) -> Self {
        // The vector is not stored: it is a rendering of the metrics that are, so it cannot drift
        // from them.
        let vector = match &breakdown {
            crate::engines::risk::RiskBreakdown::Cvss31(metrics) => metrics.vector().ok(),
            _ => None,
        };
        Self {
            risk,
            level,
            scoring_method,
            breakdown,
            vector,
            accept_expires_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RemodelSignal {
    /// Stable kind: `new_internet_entry`, `new_sensitive_data`, `new_credential`,
    /// `new_third_party`, `auth_change`, `architecture_changed`.
    pub kind: String,
    pub detail: String,
    /// The record the signal points at, so an interface can offer to open it.
    pub subject_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RemodelSignals {
    /// The revision the last successful analysis read, when one is recorded.
    pub analyzed_revision: Option<String>,
    /// The current workspace revision, when the model has one.
    pub current_revision: Option<String>,
    pub signals: Vec<RemodelSignal>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct SecurityRequirement {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    /// Stable per-model citation, e.g. `SR-001`.
    pub code: String,
    pub title: String,
    /// The testable statement: what the system must do, in the reviewer's terms.
    pub statement: String,
    pub rationale: Option<String>,
    /// `draft`, `approved`, `implemented`, `verified`, or `waived`.
    pub status: String,
    /// `low`, `medium`, `high`, or `critical`.
    pub priority: String,
    pub threat_id: Option<String>,
    pub control_implementation_id: Option<String>,
    pub element_ids_json: String,
    pub verification_method: Option<String>,
    pub verification_procedure: Option<String>,
    pub verified_by: Option<String>,
    pub verified_at: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Verification methods a requirement can name, so a report can say how it was checked.
pub const REQUIREMENT_VERIFICATION_METHODS: [&str; 7] = [
    "code_review",
    "unit_test",
    "security_test",
    "sast",
    "dast",
    "pen_test",
    "manual",
];

pub const REQUIREMENT_STATUSES: [&str; 5] =
    ["draft", "approved", "implemented", "verified", "waived"];

pub const REQUIREMENT_PRIORITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// One requirement's position in the `Threat -> Requirement -> Control -> Verification` chain.
///
/// Derived like treatment coverage: the links are the rows that already exist (the requirement's
/// own threat and control links, the control's verifications and evidence), so the projection
/// cannot disagree with them.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequirementCoverage {
    pub requirements: Vec<RequirementCoverageRow>,
    pub summary: RequirementCoverageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequirementCoverageRow {
    pub requirement_id: String,
    pub code: String,
    pub title: String,
    pub status: String,
    pub threat_id: Option<String>,
    pub control_implementation_id: Option<String>,
    pub has_control: bool,
    pub control_status: Option<String>,
    pub verified_controls: i64,
    pub evidence_count: i64,
    /// No control is linked, or the linked control is not verified while the requirement claims
    /// to be: the statement has nothing behind it yet.
    pub unsatisfied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequirementCoverageSummary {
    pub requirements: i64,
    pub unsatisfied: i64,
    pub verified: i64,
    /// Requirements with no control implementation linked at all.
    pub without_control: i64,
    /// Requirements answering no threat, so nothing in the model motivated them.
    pub without_threat: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RiskTreatment {
    pub id: String,
    pub organization_id: String,
    pub risk_id: String,
    pub strategy: String,
    pub status: String,
    pub notes: Option<String>,
    pub created_by: String,
    pub created_at: String,
    /// When an accepted risk must be reviewed again. `None` means the acceptance never expires.
    #[serde(default)]
    pub accept_expires_at: Option<String>,
}

/// One risk's position in the treatment chain: what it claims to do about the risk, and whether
/// any control actually sits behind that claim.
///
/// The link is derived, not stored. A risk reaches its controls through the threat it came from
/// (`control_implementations.threat_id`, plus any additional `threat_controls` link), which is the
/// relationship the platform already models -- a second, explicit risk-control table could disagree
/// with it and would give two ways to say the same thing.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RiskTreatmentCoverage {
    pub risk_id: String,
    pub title: String,
    pub status: String,
    pub final_score: i64,
    pub threat_id: Option<String>,
    /// The most recently recorded treatment strategy, when any treatment has been recorded.
    pub strategy: Option<String>,
    /// Control implementations linked to this risk's threat.
    pub mitigating_controls: i64,
    /// Those whose current status is `verified`.
    pub verified_controls: i64,
    /// The latest strategy claims mitigation while the parent threat has no control attached, so
    /// the treatment has nothing behind it.
    pub unsupported_mitigation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TreatmentCoverageSummary {
    pub risks: i64,
    /// Risks with no treatment recorded at all.
    pub untreated: i64,
    pub unsupported_mitigation: i64,
    /// Risks with at least one verified control on their threat.
    pub with_verified_control: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TreatmentCoverage {
    pub risks: Vec<RiskTreatmentCoverage>,
    pub summary: TreatmentCoverageSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ControlVerification {
    pub id: String,
    pub organization_id: String,
    pub implementation_id: String,
    pub result: String,
    pub procedure: Option<String>,
    pub notes: Option<String>,
    pub actor_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ControlImplementation {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub control_id: String,
    pub threat_id: Option<String>,
    pub status: String,
    pub owner: Option<String>,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Finding {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub threat_id: Option<String>,
    pub risk_id: Option<String>,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub source: String,
    pub fingerprint: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Evidence {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub kind: String,
    pub title: String,
    pub body: Option<String>,
    pub url: Option<String>,
    pub storage_ref: Option<String>,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct AnalysisRun {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub revision_id: Option<String>,
    pub job_id: Option<String>,
    pub status: String,
    pub trigger: String,
    pub rule_pack_version: Option<String>,
    pub risk_model_version: Option<String>,
    pub summary_json: String,
    pub created_by: String,
    pub created_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnalysisResult {
    pub id: String,
    pub analysis_run_id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub fingerprint: String,
    pub disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Job {
    pub id: String,
    pub organization_id: Option<String>,
    pub r#type: String,
    pub status: String,
    pub priority: i64,
    pub payload_json: String,
    pub progress: i64,
    pub result_json: Option<String>,
    pub worker_id: Option<String>,
    pub attempts: i64,
    pub max_attempts: i64,
    pub available_at: String,
    pub lease_until: Option<String>,
    pub error: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct AuditEvent {
    pub id: String,
    pub organization_id: Option<String>,
    pub actor_id: Option<String>,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub action: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub metadata_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Report {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub job_id: Option<String>,
    pub kind: String,
    pub status: String,
    pub revision_id: Option<String>,
    pub analysis_run_id: Option<String>,
    pub format: String,
    pub body: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ReportTemplate {
    pub id: String,
    pub organization_id: String,
    pub kind: String,
    pub format: String,
    pub name: String,
    pub body: String,
    pub updated_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelComment {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub author_id: String,
    pub body: String,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RulePack {
    pub id: String,
    pub organization_id: Option<String>,
    pub pack_id: String,
    pub name: String,
    pub version: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ControlPack {
    pub id: String,
    pub organization_id: Option<String>,
    pub pack_id: String,
    pub version: String,
    pub name: String,
    pub status: String,
    pub immutable: crate::db_bool::DbBool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RuleVersion {
    pub id: String,
    pub organization_id: Option<String>,
    pub pack_id: Option<String>,
    pub rule_id: String,
    pub version: String,
    pub name: String,
    pub status: String,
    pub yaml_text: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Team {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ApiToken {
    pub id: String,
    pub organization_id: String,
    pub user_id: String,
    pub name: String,
    pub scopes_json: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelRevision {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub revision_number: i64,
    pub summary: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelSnapshot {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub revision_id: String,
    pub name: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RuleException {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub rule_id: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelReference {
    pub id: String,
    pub organization_id: Option<String>,
    pub model_id: Option<String>,
    pub related_type: String,
    pub related_id: String,
    pub url: Option<String>,
    pub title: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RemediationTask {
    pub id: String,
    pub organization_id: String,
    pub finding_id: String,
    pub title: String,
    pub status: String,
    pub assignee: Option<String>,
    pub due_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelTemplate {
    pub id: String,
    pub organization_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub profile: Option<String>,
    pub architecture_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct FindingInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub threat_id: Option<String>,
    pub risk_id: Option<String>,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub source: String,
    pub created_at: String,
    pub updated_at: String,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub open_remediation: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct CandidateInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub title: String,
    pub severity: String,
    pub rule_id: String,
    pub status: String,
    pub assignee: Option<String>,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ControlInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub control_id: String,
    pub threat_id: Option<String>,
    pub status: String,
    pub owner: Option<String>,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RemediationInboxItem {
    pub id: String,
    pub organization_id: String,
    pub finding_id: String,
    pub title: String,
    pub status: String,
    pub assignee: Option<String>,
    pub due_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub finding_title: String,
    pub model_id: String,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RiskInboxItem {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub threat_id: Option<String>,
    pub scenario_id: Option<String>,
    pub title: String,
    pub status: String,
    pub scoring_method: String,
    pub final_score: i64,
    pub model_name: String,
    pub project_id: String,
    pub project_name: String,
    pub updated_at: String,
    /// Review date on the latest treatment recorded for the risk, so the Risks queue can say
    /// when an accepted risk in the queue is there because its acceptance expired.
    #[serde(default)]
    pub accept_expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Dashboard {
    pub projects: i64,
    pub models: i64,
    pub open_candidates: i64,
    pub open_risks: i64,
    pub open_findings: i64,
    pub open_controls: i64,
    pub open_remediation: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Role {
    pub id: String,
    pub organization_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub is_system: crate::db_bool::DbBool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct RiskModel {
    pub id: String,
    pub organization_id: Option<String>,
    pub name: String,
    pub version: String,
    pub definition_json: String,
    pub is_default: crate::db_bool::DbBool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ProjectMember {
    pub project_id: String,
    pub user_id: String,
    pub role_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ProjectMemberView {
    pub project_id: String,
    pub user_id: String,
    pub role_id: String,
    pub email: String,
    pub display_name: String,
    pub role_name: String,
}

/// A team roster entry. Teams group people for organization and reporting; they are deliberately
/// not an authorization scope, so a member carries no role here.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct TeamMemberView {
    pub team_id: String,
    pub user_id: String,
    pub email: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct ModelMemberView {
    pub model_id: String,
    pub user_id: String,
    pub role_id: String,
    pub email: String,
    pub display_name: String,
    pub role_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ProjectRead,
    ProjectWrite,
    ModelRead,
    ModelWrite,
    ModelLock,
    /// Approves a model. Separate from `model.write` so the person who drafted a model is not
    /// automatically the person who approves it.
    ModelApprove,
    ThreatReview,
    RiskOverride,
    ControlVerify,
    RequirementVerify,
    RulePublish,
    ReportGenerate,
    AnalysisRun,
    AuditRead,
    Admin,
}

impl Permission {
    pub fn key(self) -> &'static str {
        match self {
            Self::ProjectRead => "project.read",
            Self::ProjectWrite => "project.write",
            Self::ModelRead => "model.read",
            Self::ModelWrite => "model.write",
            Self::ModelLock => "model.lock",
            Self::ModelApprove => "model.approve",
            Self::ThreatReview => "threat.review",
            Self::RiskOverride => "risk.override",
            Self::ControlVerify => "control.verify",
            Self::RequirementVerify => "requirement.verify",
            Self::RulePublish => "rule.publish",
            Self::ReportGenerate => "report.generate",
            Self::AnalysisRun => "analysis.run",
            Self::AuditRead => "audit.read",
            Self::Admin => "admin.*",
        }
    }

    pub fn all_keys() -> &'static [(&'static str, &'static str)] {
        &[
            ("project.read", "Read projects"),
            ("project.write", "Create and update projects"),
            ("model.read", "Read threat models"),
            ("model.write", "Create and update threat models"),
            ("model.lock", "Lock architecture"),
            ("model.approve", "Approve a threat model"),
            ("threat.review", "Review threat candidates"),
            ("risk.override", "Override calculated risk"),
            ("control.verify", "Verify control implementations"),
            ("requirement.verify", "Verify security requirements"),
            ("rule.publish", "Publish immutable rule versions"),
            ("report.generate", "Generate reports"),
            ("analysis.run", "Run analysis"),
            ("audit.read", "Read audit events"),
            ("admin.*", "Organization administration"),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct Asset {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub name: String,
    pub description: Option<String>,
    pub classification: Option<String>,
    /// `data`, `service`, `credential`, `privilege`, `key`, `infrastructure`, or `third_party`.
    pub asset_class: Option<String>,
    pub confidentiality: Option<String>,
    pub integrity: Option<String>,
    pub availability: Option<String>,
    pub properties_json: String,
    pub created_at: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct DataObject {
    pub id: String,
    pub organization_id: String,
    pub model_id: String,
    pub name: String,
    pub classification: Option<String>,
    pub sensitivity: Option<String>,
    pub asset_class: Option<String>,
    pub confidentiality: Option<String>,
    pub integrity: Option<String>,
    pub availability: Option<String>,
    pub properties_json: String,
    pub created_at: String,
    pub updated_at: Option<String>,
}

/// Asset classes the platform recognises, so a credential and a privilege can be modelled as
/// what they are rather than folded into "data".
pub const ASSET_CLASSES: [&str; 7] = [
    "data",
    "service",
    "credential",
    "privilege",
    "key",
    "infrastructure",
    "third_party",
];

/// CIA levels, matching the values a data flow already accepts.
pub const CIA_LEVELS: [&str; 3] = ["low", "medium", "high"];

/// Classes whose loss is a key to privilege rather than merely a disclosure.
pub fn is_secret_asset_class(class: Option<&str>) -> bool {
    matches!(class, Some("credential" | "key" | "privilege"))
}

/// The class that says "a person or system may act as someone else".
pub fn is_privilege_asset_class(class: Option<&str>) -> bool {
    class == Some("privilege")
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct ValidationIssue {
    pub level: String,
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct CandidateHit {
    pub rule_id: String,
    pub rule_version: String,
    pub library_id: Option<String>,
    pub title: String,
    pub severity: String,
    pub confidence: f64,
    pub fingerprint: String,
    pub affected_element_ids: Vec<String>,
    pub evidence: Value,
    pub recommendations: Vec<String>,
    pub explanation: Value,
    #[serde(default)]
    pub taxonomy: Vec<TaxonomyMapping>,
}
