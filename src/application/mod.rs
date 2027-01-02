use crate::db::{DbConnection, DbPool};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;

pub mod v1;
pub mod v2;

use crate::auth::{generate_session_token, hash_password, hash_token, verify_password};
use crate::canonical::{ArchitectureDiff, CanonicalModel};
use crate::domain::{
    AnalysisPolicy, AnalysisResult, AnalysisRun, Architecture, ArchitectureElement, Asset,
    AuditEvent, AuthUser, BoundaryMembership, CandidateHit, ControlImplementation,
    ControlVerification, DataFlow, DataObject, Evidence, Finding, ModelComment, ModelReference,
    Permission, Project, RemediationTask, RemodelSignal, RemodelSignals, Report,
    RequirementCoverage, RequirementCoverageRow, RequirementCoverageSummary, Risk, RiskTreatment,
    RiskTreatmentCoverage, RiskView, RuleException, SecurityRequirement, TenantCtx, Threat,
    ThreatCandidate, ThreatModel, ThreatScenario, TreatmentCoverage, TreatmentCoverageSummary,
    TrustBoundary, ValidationIssue,
};
use crate::engines::{self, gate as gate_engine, report as report_engine, risk as risk_engine};
use crate::error::{AppError, AppResult};
use crate::ids::{new_id, now, slugify};
use crate::state::AppState;
use crate::storage::StorageBackend;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetupRequest {
    pub organization_name: String,
    pub email: String,
    pub password: String,
    pub display_name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize, Clone, ToSchema)]
pub struct LoginResponse {
    pub token: String,
    pub user: AuthUser,
}

/// The password was accepted but a second factor is still required. Kept as its own shape so
/// a client that only reads `token`/`user` keeps working unchanged.
#[derive(Debug, Serialize, ToSchema)]
pub struct MfaChallengeIssued {
    pub mfa_required: bool,
    pub challenge: String,
    pub expires_at: String,
}

/// `login` either issues a session outright or asks for the TOTP/recovery second factor.
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum LoginOutcome {
    Session(LoginResponse),
    MfaRequired(MfaChallengeIssued),
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateProject {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchProject {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateModel {
    pub name: String,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchModel {
    pub name: Option<String>,
    pub description: Option<String>,
    pub environment: Option<String>,
    /// Echo of the current lifecycle status only. A different value is refused with 400;
    /// lifecycle status changes only through `POST /api/v1/threat-models/{id}/transition`.
    pub status: Option<String>,
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArchitectureWrite {
    #[serde(default)]
    pub elements: Vec<ElementWrite>,
    #[serde(default)]
    pub flows: Vec<FlowWrite>,
    #[serde(default)]
    pub boundaries: Vec<BoundaryWrite>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ElementWrite {
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub type_name: String,
    pub subtype: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub position: Option<crate::canonical::CanonicalPoint>,
    pub size: Option<crate::canonical::CanonicalSize>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub properties: Value,
    #[serde(default)]
    pub boundary_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FlowWrite {
    pub id: Option<String>,
    pub source_id: String,
    pub target_id: String,
    pub name: Option<String>,
    pub protocol: Option<String>,
    #[serde(default)]
    pub authentication: Value,
    #[serde(default)]
    pub encryption: Value,
    #[serde(default)]
    pub data_ids: Vec<String>,
    #[serde(default)]
    pub properties: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BoundaryWrite {
    pub id: Option<String>,
    pub name: String,
    pub parent_id: Option<String>,
    pub position: Option<crate::canonical::CanonicalPoint>,
    pub size: Option<crate::canonical::CanonicalSize>,
    #[serde(default)]
    pub member_ids: Vec<String>,
    #[serde(default)]
    pub properties: Value,
}

#[derive(Debug, Clone, Deserialize, ToSchema, Default)]
pub struct ReviewAction {
    pub reason: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct PatchCandidate {
    pub severity: Option<String>,
    pub assignee: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkReview {
    pub action: String,
    pub ids: Vec<String>,
    pub reason: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RiskOverride {
    /// The analyst's own breakdown, tagged with the risk's scoring method: `factors` for DREAD,
    /// the eight base metrics for CVSS v3.1, or `likelihood`/`impact` for the matrix.
    pub breakdown: crate::engines::risk::RiskBreakdown,
    pub reason: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RiskTreat {
    pub strategy: String,
    pub notes: Option<String>,
    /// Review date for an `accept` strategy. Omitted means the acceptance never expires.
    #[serde(default)]
    pub accept_expires_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRisk {
    pub title: String,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub scenario_id: Option<String>,
    /// The breakdown, tagged with the active model's method: `factors` for DREAD, the eight base
    /// metrics for CVSS v3.1, or `likelihood`/`impact` for the matrix. The score is derived from
    /// it by that method's own rules.
    pub breakdown: crate::engines::risk::RiskBreakdown,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchRiskStatus {
    pub status: String,
    #[serde(default)]
    pub notes: Option<String>,
    /// Review date when the status is `accepted`. Omitted means the acceptance never expires.
    #[serde(default)]
    pub accept_expires_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateControl {
    pub control_id: String,
    pub threat_id: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchControl {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LinkControlThreat {
    pub threat_id: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyControl {
    pub result: String,
    #[serde(default)]
    pub notes: Option<String>,
    /// How it was checked: `code_review`, `unit_test`, `security_test`, `sast`, `dast`,
    /// `pen_test`, or `manual`. Recorded so a report can say how, not only that.
    #[serde(default)]
    pub method: Option<String>,
    /// What the verifier actually did, e.g. the request pair and the expected status.
    #[serde(default)]
    pub procedure: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSecurityRequirement {
    pub title: String,
    pub statement: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub control_implementation_id: Option<String>,
    #[serde(default)]
    pub element_ids: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchSecurityRequirement {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub statement: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub control_implementation_id: Option<String>,
    #[serde(default)]
    pub element_ids: Option<Vec<String>>,
    #[serde(default)]
    pub verification_method: Option<String>,
    #[serde(default)]
    pub verification_procedure: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifySecurityRequirement {
    /// `pass`, `partial`, or `fail`.
    pub result: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub procedure: Option<String>,
}

/// Every mutable field of a requirement, already validated. Built from a `PATCH` body plus the
/// stored row so an omitted field keeps its value.
struct RequirementFields {
    title: String,
    statement: String,
    rationale: Option<String>,
    status: String,
    priority: String,
    threat_id: Option<String>,
    control_implementation_id: Option<String>,
    element_ids_json: String,
    verification_method: Option<String>,
    verification_procedure: Option<String>,
}

/// Shape the `PATCH` request carries, reusing the stored row when a field is omitted.
fn requirement_patch(
    body: PatchSecurityRequirement,
    current: &SecurityRequirement,
) -> AppResult<RequirementFields> {
    let status_provided = body.status.is_some();
    let status = body
        .status
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| current.status.clone());
    if !crate::domain::REQUIREMENT_STATUSES.contains(&status.as_str()) {
        return Err(AppError::Validation(
            "requirement status must be draft, approved, implemented, verified, or waived".into(),
        ));
    }
    // `verified` claims the requirement was checked with evidence. Recording it as a status
    // would step around that gate, so it has to go through the verification endpoint.
    if status_provided && status == "verified" {
        return Err(AppError::Validation(
            "record a verification result instead of setting status=verified".into(),
        ));
    }
    let priority = body
        .priority
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| current.priority.clone());
    if !crate::domain::REQUIREMENT_PRIORITIES.contains(&priority.as_str()) {
        return Err(AppError::Validation(
            "requirement priority must be low, medium, high, or critical".into(),
        ));
    }
    let method = match body.verification_method {
        Some(value) => nonempty(Some(&value)).map(|v| v.to_ascii_lowercase()),
        None => current.verification_method.clone(),
    };
    if let Some(method) = method.as_deref() {
        if !crate::domain::REQUIREMENT_VERIFICATION_METHODS.contains(&method) {
            return Err(AppError::Validation(format!(
                "verification method must be one of {}",
                crate::domain::REQUIREMENT_VERIFICATION_METHODS.join(", ")
            )));
        }
    }
    let title = body
        .title
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| current.title.clone());
    if title.is_empty() {
        return Err(AppError::Validation("requirement title is required".into()));
    }
    let statement = body
        .statement
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| current.statement.clone());
    if statement.is_empty() {
        return Err(AppError::Validation(
            "requirement statement is required".into(),
        ));
    }
    let element_ids_json = match body.element_ids {
        Some(ids) => serde_json::to_string(&dedupe_ids(ids))?,
        None => current.element_ids_json.clone(),
    };
    let patch_optional = |incoming: Option<String>, existing: &Option<String>| match incoming {
        Some(value) => nonempty(Some(&value)),
        None => existing.clone(),
    };
    Ok(RequirementFields {
        title,
        statement,
        rationale: patch_optional(body.rationale, &current.rationale),
        status,
        priority,
        threat_id: patch_optional(body.threat_id, &current.threat_id),
        control_implementation_id: patch_optional(
            body.control_implementation_id,
            &current.control_implementation_id,
        ),
        element_ids_json,
        verification_method: method,
        verification_procedure: patch_optional(
            body.verification_procedure,
            &current.verification_procedure,
        ),
    })
}

fn dedupe_ids(ids: Vec<String>) -> Vec<String> {
    let mut unique = Vec::new();
    for id in ids {
        let trimmed = id.trim();
        if trimmed.is_empty() || unique.iter().any(|item: &String| item == trimmed) {
            continue;
        }
        unique.push(trimmed.to_string());
    }
    unique
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateReference {
    pub related_type: String,
    pub related_id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateEvidence {
    pub kind: String,
    pub title: String,
    pub body: Option<String>,
    pub url: Option<String>,
    pub storage_ref: Option<String>,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateAsset {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub asset_class: Option<String>,
    #[serde(default)]
    pub confidentiality: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchAsset {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub asset_class: Option<String>,
    #[serde(default)]
    pub confidentiality: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub element_ids: Option<Vec<String>>,
}

/// Validates an asset class and the three CIA levels a request carries.
fn check_asset_fields(
    asset_class: Option<&str>,
    confidentiality: Option<&str>,
    integrity: Option<&str>,
    availability: Option<&str>,
) -> AppResult<()> {
    if let Some(class) = asset_class.filter(|value| !value.is_empty()) {
        if !crate::domain::ASSET_CLASSES.contains(&class) {
            return Err(AppError::Validation(format!(
                "asset class must be one of {}",
                crate::domain::ASSET_CLASSES.join(", ")
            )));
        }
    }
    for (label, level) in [
        ("confidentiality", confidentiality),
        ("integrity", integrity),
        ("availability", availability),
    ] {
        if let Some(level) = level.filter(|value| !value.is_empty()) {
            if !crate::domain::CIA_LEVELS.contains(&level) {
                return Err(AppError::Validation(format!(
                    "{label} must be low, medium, or high"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateDataObject {
    pub name: String,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<String>,
    #[serde(default)]
    pub asset_class: Option<String>,
    #[serde(default)]
    pub confidentiality: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchDataObject {
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<String>,
    #[serde(default)]
    pub asset_class: Option<String>,
    #[serde(default)]
    pub confidentiality: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub element_ids: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchFinding {
    pub status: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportSarif {
    pub content: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SarifImportResult {
    pub imported: usize,
    pub skipped: usize,
    pub unmatched: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchThreat {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub taxonomy: Option<Vec<crate::domain::TaxonomyMapping>>,
    /// Replace the architecture elements this threat affects. Omit to keep the stored links;
    /// send an empty list to unlink every element.
    #[serde(default)]
    pub affected_element_ids: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateThreat {
    /// Instantiate a threat library item. Omit it to record a threat the analyst identified, in
    /// which case `title` is required and the threat is stored with `generated_by = "manual"`.
    #[serde(default)]
    pub library_id: Option<String>,
    #[serde(default)]
    pub affected_element_ids: Option<Vec<String>>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub stride: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub taxonomy: Option<Vec<crate::domain::TaxonomyMapping>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateScenario {
    pub threat_id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRuleException {
    pub rule_id: String,
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Partial update of a rule exception. An omitted field keeps its stored value; `expires_at`
/// set to null or blank makes the exception never expire.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchRuleException {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    #[schema(value_type = Option<String>, nullable)]
    pub expires_at: Option<Option<String>>,
}

fn deserialize_nullable_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchScenario {
    pub title: Option<String>,
    pub description: Option<String>,
    pub actor: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateReport {
    pub kind: String,
    #[serde(default)]
    pub format: Option<String>,
}

pub async fn setup_complete(pool: &DbPool) -> AppResult<bool> {
    let count: i64 = crate::sql_scalar!("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    Ok(count > 0)
}

pub async fn setup(state: &AppState, req: SetupRequest) -> AppResult<LoginResponse> {
    if setup_complete(&state.pool).await? {
        return Err(AppError::SetupComplete);
    }
    if req.organization_name.trim().is_empty() || req.email.trim().is_empty() {
        return Err(AppError::Validation(
            "organization and email are required".into(),
        ));
    }
    let ts = now();
    let org_id = new_id();
    let user_id = new_id();
    let slug = slugify(&req.organization_name);
    let password_hash = hash_password(&req.password)?;
    crate::sql!(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&org_id)
    .bind(req.organization_name.trim())
    .bind(if slug.is_empty() {
        org_id.clone()
    } else {
        slug
    })
    .bind(&ts)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    crate::sql!(
        "INSERT INTO users (id, organization_id, email, display_name, password_hash, role_id, status, email_verified_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'role-owner', 'active', ?, ?, ?)",
    )
    .bind(&user_id)
    .bind(&org_id)
    .bind(req.email.trim().to_ascii_lowercase())
    .bind(req.display_name.trim())
    .bind(password_hash)
    .bind(&ts)
    .bind(&ts)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        Some(&org_id),
        Some(&user_id),
        "organization",
        Some(&org_id),
        "setup",
        None,
        json!({}),
    )
    .await?;
    issue_session(state, &user_id).await
}

pub async fn login(
    state: &AppState,
    req: LoginRequest,
    ip: Option<String>,
) -> AppResult<LoginOutcome> {
    let email = req.email.trim().to_ascii_lowercase();
    state.limiter.check(&email)?;
    let row = crate::sql_as!((String, String, String, String, String, i64, Option<String>),
        "SELECT id, organization_id, display_name, password_hash, status, failed_login_count, locked_until FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    let (user_id, org_id, _display, password_hash, status, failed, locked_until) = row;
    if status != "active" {
        return Err(AppError::Forbidden);
    }
    if let Some(until) = locked_until {
        if until > now() {
            return Err(AppError::RateLimited);
        }
    }
    if !verify_password(&req.password, &password_hash)? {
        let failed = failed + 1;
        let locked = if failed >= 8 {
            Some((chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339())
        } else {
            None
        };
        crate::sql!("UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?")
            .bind(failed)
            .bind(locked)
            .bind(&user_id)
            .execute(&state.pool)
            .await?;
        return Err(AppError::Unauthorized);
    }
    crate::sql!("UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?")
        .bind(&user_id)
        .execute(&state.pool)
        .await?;
    state.limiter.clear(&email);

    // A confirmed second factor blocks session issuance until the challenge is answered.
    if mfa_is_confirmed(&state.pool, &user_id).await? {
        let issued = issue_mfa_challenge(state, &org_id, &user_id).await?;
        audit(
            &state.pool,
            Some(&org_id),
            Some(&user_id),
            "user",
            Some(&user_id),
            "mfa_challenge",
            ip,
            json!({}),
        )
        .await?;
        return Ok(LoginOutcome::MfaRequired(issued));
    }

    let resp = issue_session(state, &user_id).await?;
    audit(
        &state.pool,
        Some(&org_id),
        Some(&user_id),
        "session",
        Some(&user_id),
        "login",
        ip,
        json!({}),
    )
    .await?;
    Ok(LoginOutcome::Session(resp))
}

async fn issue_session(state: &AppState, user_id: &str) -> AppResult<LoginResponse> {
    let token = generate_session_token();
    let token_hash = hash_token(&token);
    let ts = now();
    let expires =
        (chrono::Utc::now() + chrono::Duration::hours(state.config.session_ttl_hours)).to_rfc3339();
    let session_id = new_id();
    let user = load_auth_user(&state.pool, user_id).await?;
    crate::sql!(
        "INSERT INTO sessions (id, organization_id, user_id, token_hash, expires_at, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(&user.organization_id)
    .bind(user_id)
    .bind(&token_hash)
    .bind(&expires)
    .bind(&ts)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    Ok(LoginResponse { token, user })
}

// ---------------------------------------------------------------------------------------
// TOTP second factor for the local password path.
// ---------------------------------------------------------------------------------------

/// How long a second-factor challenge stays valid after a correct password.
const MFA_CHALLENGE_TTL_MINUTES: i64 = 5;
/// Wrong codes allowed per challenge before the challenge is burned.
const MFA_CHALLENGE_MAX_ATTEMPTS: i64 = 5;
const MFA_ISSUER: &str = "Threat Forge";

#[derive(Debug, Serialize, ToSchema)]
pub struct MfaStatus {
    /// False when no `THREAT_FORGE_ENCRYPTION_KEY` is configured, so enrolment would fail closed.
    pub available: bool,
    pub enabled: bool,
    pub confirmed_at: Option<String>,
    pub recovery_codes_remaining: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MfaEnrollment {
    pub secret: String,
    pub otpauth_uri: String,
    pub issuer: String,
    pub account: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MfaConfirmation {
    pub confirmed_at: String,
    /// Shown once. Only hashes are stored.
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaCode {
    pub code: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaDisable {
    pub password: String,
    pub code: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaVerify {
    pub challenge: String,
    pub code: String,
}

fn mfa_now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn mfa_key(state: &AppState) -> AppResult<&str> {
    state.config.mfa_encryption_key.as_deref().ok_or_else(|| {
        AppError::Validation(
            "MFA is unavailable: THREAT_FORGE_ENCRYPTION_KEY is not configured (base64 of 32 bytes)"
                .into(),
        )
    })
}

async fn mfa_is_confirmed(pool: &DbPool, user_id: &str) -> AppResult<bool> {
    let confirmed: Option<Option<String>> =
        crate::sql_scalar!("SELECT confirmed_at FROM user_mfa WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(matches!(confirmed, Some(Some(_))))
}

async fn mfa_secret_for(state: &AppState, user_id: &str) -> AppResult<String> {
    let key = mfa_key(state)?.to_string();
    let secret_enc: String =
        crate::sql_scalar!("SELECT secret_enc FROM user_mfa WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::Validation("MFA is not enrolled for this account".into()))?;
    crate::mfa::decrypt_secret(&key, &secret_enc)
}

/// Consume a recovery code exactly once. The `used_at IS NULL` guard plus the affected-row
/// check keeps a concurrent double submit from redeeming the same code twice.
async fn consume_recovery_code(
    pool: &DbPool,
    organization_id: &str,
    user_id: &str,
    code: &str,
) -> AppResult<bool> {
    let code_hash = crate::mfa::hash_recovery_code(code);
    let id: Option<String> = crate::sql_scalar!(
        "SELECT id FROM user_mfa_recovery_codes
         WHERE organization_id=? AND user_id=? AND code_hash=? AND used_at IS NULL",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(&code_hash)
    .fetch_optional(pool)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    let result =
        crate::sql!("UPDATE user_mfa_recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL")
            .bind(now())
            .bind(&id)
            .execute(pool)
            .await?;
    Ok(result.rows_affected() == 1)
}

/// Accept a current TOTP code or an unused recovery code.
async fn mfa_check_code(
    state: &AppState,
    organization_id: &str,
    user_id: &str,
    code: &str,
) -> AppResult<bool> {
    let secret = match mfa_secret_for(state, user_id).await {
        Ok(secret) => secret,
        Err(AppError::Validation(_)) => return Ok(false),
        Err(err) => return Err(err),
    };
    if crate::mfa::verify_code(&secret, code, mfa_now())? {
        return Ok(true);
    }
    consume_recovery_code(&state.pool, organization_id, user_id, code).await
}

async fn issue_mfa_challenge(
    state: &AppState,
    organization_id: &str,
    user_id: &str,
) -> AppResult<MfaChallengeIssued> {
    let challenge = generate_session_token();
    let expires_at =
        (chrono::Utc::now() + chrono::Duration::minutes(MFA_CHALLENGE_TTL_MINUTES)).to_rfc3339();
    // Only ever one live challenge per user.
    crate::sql!("DELETE FROM mfa_challenges WHERE user_id=? AND organization_id=?")
        .bind(user_id)
        .bind(organization_id)
        .execute(&state.pool)
        .await?;
    crate::sql!(
        "INSERT INTO mfa_challenges (id, organization_id, user_id, token_hash, attempts, expires_at, created_at)
         VALUES (?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(new_id())
    .bind(organization_id)
    .bind(user_id)
    .bind(hash_token(&challenge))
    .bind(&expires_at)
    .bind(now())
    .execute(&state.pool)
    .await?;
    Ok(MfaChallengeIssued {
        mfa_required: true,
        challenge,
        expires_at,
    })
}

/// Answer a challenge issued by `login` with a TOTP or recovery code.
pub async fn verify_mfa_challenge(
    state: &AppState,
    body: MfaVerify,
    ip: Option<String>,
) -> AppResult<LoginResponse> {
    let challenge = body.challenge.trim();
    if challenge.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let row = crate::sql_as!((String, String, String, i64, String),
        "SELECT id, organization_id, user_id, attempts, expires_at FROM mfa_challenges WHERE token_hash = ?",
    )
    .bind(hash_token(challenge))
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;
    let (id, organization_id, user_id, attempts, expires_at) = row;

    if expires_at < now() || attempts >= MFA_CHALLENGE_MAX_ATTEMPTS {
        crate::sql!("DELETE FROM mfa_challenges WHERE id=?")
            .bind(&id)
            .execute(&state.pool)
            .await?;
        return Err(if attempts >= MFA_CHALLENGE_MAX_ATTEMPTS {
            AppError::RateLimited
        } else {
            AppError::Unauthorized
        });
    }

    let status: String = crate::sql_scalar!("SELECT status FROM users WHERE id = ?")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if status != "active" {
        crate::sql!("DELETE FROM mfa_challenges WHERE id=?")
            .bind(&id)
            .execute(&state.pool)
            .await?;
        return Err(AppError::Forbidden);
    }

    if !mfa_check_code(state, &organization_id, &user_id, &body.code).await? {
        crate::sql!("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await?;
        audit(
            &state.pool,
            Some(&organization_id),
            Some(&user_id),
            "user",
            Some(&user_id),
            "mfa_failed",
            ip,
            json!({}),
        )
        .await?;
        return Err(AppError::Unauthorized);
    }

    crate::sql!("DELETE FROM mfa_challenges WHERE id=?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    let resp = issue_session(state, &user_id).await?;
    audit(
        &state.pool,
        Some(&organization_id),
        Some(&user_id),
        "session",
        Some(&user_id),
        "mfa_login",
        ip,
        json!({}),
    )
    .await?;
    Ok(resp)
}

pub async fn mfa_status(state: &AppState, ctx: &TenantCtx) -> AppResult<MfaStatus> {
    let confirmed_at: Option<Option<String>> = crate::sql_scalar!(
        "SELECT confirmed_at FROM user_mfa WHERE user_id = ? AND organization_id = ?",
    )
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let enabled = matches!(confirmed_at, Some(Some(_)));
    let recovery_codes_remaining: i64 = crate::sql_scalar!(
        "SELECT COUNT(*) FROM user_mfa_recovery_codes
         WHERE user_id=? AND organization_id=? AND used_at IS NULL",
    )
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .fetch_one(&state.pool)
    .await?;
    Ok(MfaStatus {
        available: state.config.mfa_encryption_key.is_some(),
        enabled,
        confirmed_at: confirmed_at.flatten(),
        recovery_codes_remaining,
    })
}

/// Start enrolment: mint a secret, store it encrypted and unconfirmed, and return the
/// provisioning URI. The secret is returned once so the user can add it to an authenticator.
pub async fn mfa_enroll(state: &AppState, ctx: &TenantCtx) -> AppResult<MfaEnrollment> {
    let key = mfa_key(state)?.to_string();
    if mfa_is_confirmed(&state.pool, &ctx.user_id).await? {
        return Err(AppError::Validation(
            "MFA is already enabled for this account".into(),
        ));
    }
    let user = load_auth_user(&state.pool, &ctx.user_id).await?;
    let secret = crate::mfa::generate_secret();
    let secret_enc = crate::mfa::encrypt_secret(&key, &secret)?;
    let ts = now();
    crate::sql!(
        "INSERT INTO user_mfa (user_id, organization_id, secret_enc, confirmed_at, created_at, updated_at)
         VALUES (?, ?, ?, NULL, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc, confirmed_at=NULL, updated_at=excluded.updated_at",
    )
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .bind(&secret_enc)
    .bind(&ts)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&ctx.user_id),
        "mfa_enroll_started",
        None,
        json!({}),
    )
    .await?;
    Ok(MfaEnrollment {
        otpauth_uri: crate::mfa::otpauth_uri(MFA_ISSUER, &user.email, &secret),
        secret,
        issuer: MFA_ISSUER.to_string(),
        account: user.email,
    })
}

/// Confirm enrolment with a code from the authenticator and mint recovery codes.
pub async fn mfa_confirm(
    state: &AppState,
    ctx: &TenantCtx,
    code: &str,
) -> AppResult<MfaConfirmation> {
    let key = mfa_key(state)?.to_string();
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT secret_enc, confirmed_at FROM user_mfa WHERE user_id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((secret_enc, confirmed_at)) = row else {
        return Err(AppError::Validation(
            "MFA is not enrolled for this account".into(),
        ));
    };
    if confirmed_at.is_some() {
        return Err(AppError::Validation(
            "MFA is already enabled for this account".into(),
        ));
    }
    let secret = crate::mfa::decrypt_secret(&key, &secret_enc)?;
    if !crate::mfa::verify_code(&secret, code, mfa_now())? {
        return Err(AppError::Unauthorized);
    }

    let ts = now();
    crate::sql!(
        "UPDATE user_mfa SET confirmed_at=?, updated_at=? WHERE user_id=? AND organization_id=?",
    )
    .bind(&ts)
    .bind(&ts)
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .execute(&state.pool)
    .await?;
    crate::sql!("DELETE FROM user_mfa_recovery_codes WHERE user_id=? AND organization_id=?")
        .bind(&ctx.user_id)
        .bind(&ctx.organization_id)
        .execute(&state.pool)
        .await?;
    let codes = crate::mfa::generate_recovery_codes();
    for code in &codes {
        crate::sql!(
            "INSERT INTO user_mfa_recovery_codes (id, organization_id, user_id, code_hash, used_at, created_at)
             VALUES (?, ?, ?, ?, NULL, ?)",
        )
        .bind(new_id())
        .bind(&ctx.organization_id)
        .bind(&ctx.user_id)
        .bind(crate::mfa::hash_recovery_code(code))
        .bind(&ts)
        .execute(&state.pool)
        .await?;
    }
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&ctx.user_id),
        "mfa_enabled",
        None,
        json!({}),
    )
    .await?;
    Ok(MfaConfirmation {
        confirmed_at: ts,
        recovery_codes: codes,
    })
}

/// Disable MFA. Requires the account password plus a current TOTP or recovery code.
pub async fn mfa_disable(state: &AppState, ctx: &TenantCtx, body: MfaDisable) -> AppResult<()> {
    let hash: String =
        crate::sql_scalar!("SELECT password_hash FROM users WHERE id=? AND organization_id=?")
            .bind(&ctx.user_id)
            .bind(&ctx.organization_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or(AppError::Unauthorized)?;
    if !verify_password(&body.password, &hash)? {
        return Err(AppError::Unauthorized);
    }
    if !mfa_check_code(state, &ctx.organization_id, &ctx.user_id, &body.code).await? {
        return Err(AppError::Unauthorized);
    }
    for statement in [
        "DELETE FROM user_mfa WHERE user_id=? AND organization_id=?",
        "DELETE FROM user_mfa_recovery_codes WHERE user_id=? AND organization_id=?",
        "DELETE FROM mfa_challenges WHERE user_id=? AND organization_id=?",
    ] {
        crate::sql!(statement)
            .bind(&ctx.user_id)
            .bind(&ctx.organization_id)
            .execute(&state.pool)
            .await?;
    }
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&ctx.user_id),
        "mfa_disabled",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn logout(pool: &DbPool, token: &str) -> AppResult<()> {
    crate::sql!("DELETE FROM sessions WHERE token_hash = ?")
        .bind(hash_token(token))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn logout_all(pool: &DbPool, ctx: &TenantCtx) -> AppResult<()> {
    crate::sql!("DELETE FROM sessions WHERE user_id = ? AND organization_id = ?")
        .bind(&ctx.user_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "session",
        Some(&ctx.user_id),
        "logout_all",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangePassword {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    pool: &DbPool,
    ctx: &TenantCtx,
    body: ChangePassword,
    current_session_token: &str,
) -> AppResult<()> {
    let hash: String =
        crate::sql_scalar!("SELECT password_hash FROM users WHERE id=? AND organization_id=?")
            .bind(&ctx.user_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::Unauthorized)?;
    if !verify_password(&body.current_password, &hash)? {
        return Err(AppError::Unauthorized);
    }
    let new_hash = hash_password(&body.new_password)?;
    let ts = now();
    crate::sql!("UPDATE users SET password_hash=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(&new_hash)
        .bind(&ts)
        .bind(&ctx.user_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    // Drop other sessions; keep the current one.
    crate::sql!("DELETE FROM sessions WHERE user_id=? AND organization_id=? AND token_hash <> ?")
        .bind(&ctx.user_id)
        .bind(&ctx.organization_id)
        .bind(hash_token(current_session_token))
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&ctx.user_id),
        "password_change",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordResetRequest {
    pub email: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasswordResetIssued {
    pub ok: bool,
    /// Present when an account matched. Local single-binary v1 returns the token instead of email delivery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordResetConfirm {
    pub token: String,
    pub new_password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EmailVerifyIssued {
    pub token: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct EmailVerifyConfirm {
    pub token: String,
}

async fn issue_auth_token(
    pool: &DbPool,
    organization_id: &str,
    user_id: &str,
    purpose: &str,
    ttl_hours: i64,
) -> AppResult<(String, String)> {
    crate::sql!("DELETE FROM auth_tokens WHERE user_id=? AND purpose=? AND used_at IS NULL")
        .bind(user_id)
        .bind(purpose)
        .execute(pool)
        .await?;
    let raw = generate_session_token();
    let id = new_id();
    let ts = now();
    let expires = (chrono::Utc::now() + chrono::Duration::hours(ttl_hours)).to_rfc3339();
    crate::sql!(
        "INSERT INTO auth_tokens (id, organization_id, user_id, purpose, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(organization_id)
    .bind(user_id)
    .bind(purpose)
    .bind(hash_token(&raw))
    .bind(&expires)
    .bind(&ts)
    .execute(pool)
    .await?;
    Ok((raw, expires))
}

pub async fn request_password_reset(
    state: &AppState,
    body: PasswordResetRequest,
) -> AppResult<PasswordResetIssued> {
    let email = body.email.trim().to_ascii_lowercase();
    state.limiter.check(&format!("reset:{email}"))?;
    let row: Option<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, organization_id FROM users WHERE email=? AND status='active'",
        )
        .as_ref(),
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let Some((user_id, org_id)) = row else {
        return Ok(PasswordResetIssued {
            ok: true,
            token: None,
            expires_at: None,
        });
    };
    let (token, expires_at) =
        issue_auth_token(&state.pool, &org_id, &user_id, "password_reset", 1).await?;
    audit(
        &state.pool,
        Some(&org_id),
        Some(&user_id),
        "user",
        Some(&user_id),
        "password_reset_request",
        None,
        json!({}),
    )
    .await?;
    Ok(PasswordResetIssued {
        ok: true,
        token: Some(token),
        expires_at: Some(expires_at),
    })
}

pub async fn confirm_password_reset(pool: &DbPool, body: PasswordResetConfirm) -> AppResult<()> {
    let token_hash = hash_token(body.token.trim());
    let row: Option<(String, String, String, String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, organization_id, user_id, expires_at, used_at FROM auth_tokens
         WHERE token_hash=? AND purpose='password_reset'",
        )
        .as_ref(),
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;
    let Some((id, org_id, user_id, expires_at, used_at)) = row else {
        return Err(AppError::Unauthorized);
    };
    if used_at.is_some() || expires_at < now() {
        return Err(AppError::Unauthorized);
    }
    let new_hash = hash_password(&body.new_password)?;
    let ts = now();
    crate::sql!("UPDATE users SET password_hash=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(&new_hash)
        .bind(&ts)
        .bind(&user_id)
        .bind(&org_id)
        .execute(pool)
        .await?;
    crate::sql!("UPDATE auth_tokens SET used_at=? WHERE id=?")
        .bind(&ts)
        .bind(&id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM sessions WHERE user_id=? AND organization_id=?")
        .bind(&user_id)
        .bind(&org_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&org_id),
        Some(&user_id),
        "user",
        Some(&user_id),
        "password_reset_confirm",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn request_email_verification(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<EmailVerifyIssued> {
    let row: Option<Option<String>> =
        crate::sql_scalar!("SELECT email_verified_at FROM users WHERE id=? AND organization_id=?")
            .bind(&ctx.user_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    let Some(verified) = row else {
        return Err(AppError::NotFound("user".into()));
    };
    if verified.is_some() {
        return Err(AppError::Validation("email is already verified".into()));
    }
    let (token, expires_at) =
        issue_auth_token(pool, &ctx.organization_id, &ctx.user_id, "email_verify", 24).await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&ctx.user_id),
        "email_verify_request",
        None,
        json!({}),
    )
    .await?;
    Ok(EmailVerifyIssued { token, expires_at })
}

pub async fn confirm_email_verification(pool: &DbPool, body: EmailVerifyConfirm) -> AppResult<()> {
    let token_hash = hash_token(body.token.trim());
    let row: Option<(String, String, String, String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, organization_id, user_id, expires_at, used_at FROM auth_tokens
         WHERE token_hash=? AND purpose='email_verify'",
        )
        .as_ref(),
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;
    let Some((id, org_id, user_id, expires_at, used_at)) = row else {
        return Err(AppError::Unauthorized);
    };
    if used_at.is_some() || expires_at < now() {
        return Err(AppError::Unauthorized);
    }
    let ts = now();
    crate::sql!(
        "UPDATE users SET email_verified_at=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&ts)
    .bind(&ts)
    .bind(&user_id)
    .bind(&org_id)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE auth_tokens SET used_at=? WHERE id=?")
        .bind(&ts)
        .bind(&id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&org_id),
        Some(&user_id),
        "user",
        Some(&user_id),
        "email_verify_confirm",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn load_auth_user(pool: &DbPool, user_id: &str) -> AppResult<AuthUser> {
    let (id, org, email, display, role_name, email_verified_at): (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    ) = sqlx::query_as(
        crate::db::translate(
            "SELECT u.id, u.organization_id, u.email, u.display_name, r.name, u.email_verified_at
         FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?",
        )
        .as_ref(),
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("user".into()))?;
    let permissions: Vec<String> = crate::sql_scalar!(
        "SELECT p.key FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
         JOIN users u ON u.role_id = rp.role_id WHERE u.id = ?",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(AuthUser {
        id,
        organization_id: org,
        email,
        display_name: display,
        role: role_name,
        permissions,
        email_verified: email_verified_at.is_some(),
    })
}

pub async fn ctx_from_token(pool: &DbPool, token: &str) -> AppResult<TenantCtx> {
    let token_hash = hash_token(token);
    let row =
        crate::sql_as!((String, String, String),
        "SELECT s.user_id, s.organization_id, s.expires_at FROM sessions s WHERE s.token_hash = ?",
    )
        .bind(&token_hash)
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else {
        return v1::ctx_from_api_token(pool, token).await;
    };
    if row.2 < now() {
        crate::sql!("DELETE FROM sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(pool)
            .await?;
        return Err(AppError::Unauthorized);
    }
    crate::sql!("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
        .bind(now())
        .bind(&token_hash)
        .execute(pool)
        .await?;
    let user = load_auth_user(pool, &row.0).await?;
    Ok(TenantCtx {
        organization_id: user.organization_id,
        user_id: user.id,
        email: user.email,
        display_name: user.display_name,
        role: user.role,
        permissions: user.permissions.into_iter().collect(),
        request_id: new_id(),
    })
}

pub async fn on_project(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
    permission: Permission,
) -> AppResult<()> {
    if ctx.has(permission) {
        return Ok(());
    }
    let granted: i64 = crate::sql_scalar!(
        "SELECT COUNT(*) FROM project_members pm
         JOIN projects p ON p.id = pm.project_id
         JOIN role_permissions rp ON rp.role_id = pm.role_id
         JOIN permissions perm ON perm.id = rp.permission_id
         WHERE pm.project_id=? AND pm.user_id=? AND p.organization_id=?
           AND (perm.key=? OR perm.key='admin.*')",
    )
    .bind(project_id)
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .bind(permission.key())
    .fetch_one(pool)
    .await?;
    if granted > 0 {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

pub async fn on_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    permission: Permission,
) -> AppResult<()> {
    let granted: i64 = crate::sql_scalar!(
        "SELECT COUNT(*) FROM threat_model_members mm
         JOIN threat_models tm ON tm.id = mm.model_id
         JOIN role_permissions rp ON rp.role_id = mm.role_id
         JOIN permissions perm ON perm.id = rp.permission_id
         WHERE mm.model_id=? AND mm.user_id=? AND tm.organization_id=?
           AND (perm.key=? OR perm.key='admin.*')",
    )
    .bind(model_id)
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .bind(permission.key())
    .fetch_one(pool)
    .await?;
    if granted > 0 {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Organization role, or any project/model membership that grants `permission`.
pub async fn holds_granted(
    pool: &DbPool,
    ctx: &TenantCtx,
    permission: Permission,
) -> AppResult<bool> {
    if ctx.has(permission) {
        return Ok(true);
    }
    let key = permission.key();
    let granted: i64 = crate::sql_scalar!(
        "SELECT (
            SELECT COUNT(*) FROM project_members pm
            JOIN projects p ON p.id = pm.project_id
            JOIN role_permissions rp ON rp.role_id = pm.role_id
            JOIN permissions perm ON perm.id = rp.permission_id
            WHERE pm.user_id=? AND p.organization_id=?
              AND (perm.key=? OR perm.key='admin.*')
         ) + (
            SELECT COUNT(*) FROM threat_model_members mm
            JOIN threat_models tm ON tm.id = mm.model_id
            JOIN role_permissions rp ON rp.role_id = mm.role_id
            JOIN permissions perm ON perm.id = rp.permission_id
            WHERE mm.user_id=? AND tm.organization_id=?
              AND (perm.key=? OR perm.key='admin.*')
         )",
    )
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .bind(key)
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .bind(key)
    .fetch_one(pool)
    .await?;
    Ok(granted > 0)
}

pub async fn require_granted(
    pool: &DbPool,
    ctx: &TenantCtx,
    permission: Permission,
) -> AppResult<()> {
    if holds_granted(pool, ctx, permission).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

async fn model_read_in_project(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
) -> AppResult<bool> {
    let granted: i64 = crate::sql_scalar!(
        "SELECT COUNT(*) FROM threat_model_members mm
         JOIN threat_models tm ON tm.id = mm.model_id
         JOIN role_permissions rp ON rp.role_id = mm.role_id
         JOIN permissions perm ON perm.id = rp.permission_id
         WHERE tm.project_id=? AND tm.organization_id=? AND mm.user_id=?
           AND (perm.key='model.read' OR perm.key='admin.*')",
    )
    .bind(project_id)
    .bind(&ctx.organization_id)
    .bind(&ctx.user_id)
    .fetch_one(pool)
    .await?;
    Ok(granted > 0)
}

pub async fn list_projects(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<Project>> {
    if ctx.has(Permission::ProjectRead) {
        return Ok(crate::sql_as!(
            Project,
            "SELECT * FROM projects WHERE organization_id = ? ORDER BY created_at DESC",
        )
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?);
    }
    Ok(crate::sql_as!(
        Project,
        "SELECT p.* FROM projects p
         JOIN project_members pm ON pm.project_id = p.id
         WHERE p.organization_id=? AND pm.user_id=?
         UNION
         SELECT p.* FROM projects p
         JOIN threat_models tm ON tm.project_id = p.id AND tm.organization_id = p.organization_id
         JOIN threat_model_members mm ON mm.model_id = tm.id AND mm.user_id=?
         JOIN role_permissions rp ON rp.role_id = mm.role_id
         JOIN permissions perm ON perm.id = rp.permission_id
         WHERE p.organization_id=? AND (perm.key='model.read' OR perm.key='admin.*')
         ORDER BY created_at DESC",
    )
    .bind(&ctx.organization_id)
    .bind(&ctx.user_id)
    .bind(&ctx.user_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_project(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateProject,
) -> AppResult<Project> {
    ctx.require(Permission::ProjectWrite)?;
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO projects (id, organization_id, name, description, status, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'active', ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.name.trim())
    .bind(&req.description)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql!("INSERT INTO project_members (project_id, user_id, role_id) VALUES (?, ?, ?)")
        .bind(&id)
        .bind(&ctx.user_id)
        .bind("role-owner")
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "project",
        Some(&id),
        "create",
        None,
        json!({"name": req.name}),
    )
    .await?;
    get_project(pool, ctx, &id).await
}

pub async fn patch_project(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    req: PatchProject,
) -> AppResult<Project> {
    let current = get_project(pool, ctx, id).await?;
    on_project(pool, ctx, id, Permission::ProjectWrite).await?;
    let name = match req.name {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation("project name is required".into()));
            }
            trimmed.to_string()
        }
        None => current.name,
    };
    let description = match req.description {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value.trim().to_string()),
        None => current.description,
    };
    let ts = now();
    crate::sql!(
        "UPDATE projects SET name=?, description=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&name)
    .bind(&description)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "project",
        Some(id),
        "update",
        None,
        json!({"name": name}),
    )
    .await?;
    get_project(pool, ctx, id).await
}

pub async fn delete_project(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let project = get_project(pool, ctx, id).await?;
    on_project(pool, ctx, id, Permission::ProjectWrite).await?;
    // Break non-cascade FKs that can block nested threat_model deletion.
    let model_ids: Vec<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id FROM threat_models WHERE project_id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    for (model_id,) in &model_ids {
        clear_model_fk_blockers(pool, &ctx.organization_id, model_id).await?;
    }
    let result = crate::sql!("DELETE FROM projects WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("project".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "project",
        Some(id),
        "delete",
        None,
        json!({"name": project.name}),
    )
    .await?;
    Ok(())
}

pub async fn get_project(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<Project> {
    let project = crate::sql_as!(
        Project,
        "SELECT * FROM projects WHERE id = ? AND organization_id = ?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("project".into()))?;
    match on_project(pool, ctx, id, Permission::ProjectRead).await {
        Ok(()) => Ok(project),
        Err(AppError::Forbidden) if model_read_in_project(pool, ctx, id).await? => Ok(project),
        Err(err) => Err(err),
    }
}

pub async fn list_models(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
) -> AppResult<Vec<ThreatModel>> {
    let project = get_project(pool, ctx, project_id).await?;
    if on_project(pool, ctx, &project.id, Permission::ModelRead)
        .await
        .is_ok()
    {
        return Ok(crate::sql_as!(ThreatModel,
            "SELECT * FROM threat_models WHERE project_id = ? AND organization_id = ? ORDER BY created_at DESC",
        )
        .bind(project_id)
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?);
    }
    Ok(crate::sql_as!(
        ThreatModel,
        "SELECT tm.* FROM threat_models tm
         JOIN threat_model_members mm ON mm.model_id = tm.id AND mm.user_id=?
         JOIN role_permissions rp ON rp.role_id = mm.role_id
         JOIN permissions perm ON perm.id = rp.permission_id
         WHERE tm.project_id=? AND tm.organization_id=?
           AND (perm.key='model.read' OR perm.key='admin.*')
         ORDER BY tm.created_at DESC",
    )
    .bind(&ctx.user_id)
    .bind(project_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
    req: CreateModel,
) -> AppResult<ThreatModel> {
    let project = get_project(pool, ctx, project_id).await?;
    on_project(pool, ctx, &project.id, Permission::ModelWrite).await?;
    let id = new_id();
    let ts = now();
    let tags = serde_json::to_string(&req.tags.unwrap_or_default())?;
    let profile = modeling_profile(req.profile)?;
    crate::sql!(
        "INSERT INTO threat_models (id, organization_id, project_id, name, description, environment, status, architecture_locked, tags_json, profile, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'draft', FALSE, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(project_id)
    .bind(req.name.trim())
    .bind(&req.description)
    .bind(&req.environment)
    .bind(tags)
    .bind(&profile)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(&id),
        "create",
        None,
        json!({}),
    )
    .await?;
    get_model(pool, ctx, &id).await
}

pub async fn get_model(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<ThreatModel> {
    get_model_for(pool, ctx, id, Permission::ModelRead).await
}

pub async fn get_model_for(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    permission: Permission,
) -> AppResult<ThreatModel> {
    let model = crate::sql_as!(
        ThreatModel,
        "SELECT * FROM threat_models WHERE id = ? AND organization_id = ?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("threat model".into()))?;
    match on_project(pool, ctx, &model.project_id, permission).await {
        Ok(()) => Ok(model),
        Err(AppError::Forbidden) => {
            on_model(pool, ctx, &model.id, permission).await?;
            Ok(model)
        }
        Err(err) => Err(err),
    }
}

pub async fn delete_model(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let model = get_model_for(pool, ctx, id, Permission::ModelWrite).await?;
    clear_model_fk_blockers(pool, &ctx.organization_id, id).await?;
    let result = crate::sql!("DELETE FROM threat_models WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("threat model".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(id),
        "delete",
        None,
        json!({"name": model.name, "project_id": model.project_id}),
    )
    .await?;
    Ok(())
}

/// Null optional FKs that lack ON DELETE CASCADE so model/project deletes succeed.
async fn clear_model_fk_blockers(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<()> {
    crate::sql!(
        "UPDATE risks SET threat_id=NULL, scenario_id=NULL WHERE model_id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE threats SET candidate_id=NULL WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM references_table WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn patch_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    req: PatchModel,
) -> AppResult<ThreatModel> {
    let current = get_model_for(pool, ctx, id, Permission::ModelWrite).await?;
    let name = match req.name {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation("threat model name is required".into()));
            }
            trimmed.to_string()
        }
        None => current.name,
    };
    let description = req.description.or(current.description);
    let environment = req.environment.or(current.environment);
    // Lifecycle status moves only through `transition_model`, which checks the allowed
    // transitions, `model.approve` for approval, and validation plus the release gate for
    // publishing. A PATCH may echo the current status back, but must not change it.
    if let Some(next) = req.status.as_deref() {
        if next != current.status {
            return Err(AppError::Validation(format!(
                "lifecycle status cannot be changed with PATCH ({} to {next}); use POST /api/v1/threat-models/{{id}}/transition",
                current.status
            )));
        }
    }
    let status = current.status;
    let tags = if let Some(tags) = req.tags {
        serde_json::to_string(&tags)?
    } else {
        current.tags_json
    };
    let profile = if req.profile.is_some() {
        modeling_profile(req.profile)?
    } else {
        current.profile
    };
    crate::sql!(
        "UPDATE threat_models SET name=?, description=?, environment=?, status=?, tags_json=?, profile=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(name)
    .bind(description)
    .bind(environment)
    .bind(status)
    .bind(tags)
    .bind(profile)
    .bind(now())
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    get_model(pool, ctx, id).await
}

fn modeling_profile(raw: Option<String>) -> AppResult<Option<String>> {
    let Some(value) = raw
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    match value.as_str() {
        "sdl" | "web-api" | "cloud" | "microservice" => Ok(Some(value)),
        "cloud-native" => Ok(Some("cloud".into())),
        "services" => Ok(Some("microservice".into())),
        _ => Err(AppError::Validation(
            "profile must be sdl, web-api, cloud, or microservice".into(),
        )),
    }
}

pub async fn set_lock(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    locked: bool,
) -> AppResult<ThreatModel> {
    let _ = get_model_for(pool, ctx, id, Permission::ModelLock).await?;
    crate::sql!("UPDATE threat_models SET architecture_locked=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(locked)
        .bind(now())
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(id),
        if locked { "lock" } else { "unlock" },
        None,
        json!({}),
    )
    .await?;
    get_model(pool, ctx, id).await
}

pub async fn get_architecture(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Architecture> {
    let _ = get_model(pool, ctx, model_id).await?;
    let elements =
        crate::sql_as!(ArchitectureElement,
        "SELECT * FROM architecture_elements WHERE model_id=? AND organization_id=? ORDER BY name",
    )
        .bind(model_id)
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?;
    let flows = crate::sql_as!(
        DataFlow,
        "SELECT * FROM data_flows WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let boundaries = crate::sql_as!(
        TrustBoundary,
        "SELECT * FROM trust_boundaries WHERE model_id=? AND organization_id=? ORDER BY name",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let memberships = crate::sql_as!(
        BoundaryMembership,
        "SELECT bm.boundary_id, bm.element_id FROM boundary_memberships bm
         JOIN trust_boundaries tb ON tb.id = bm.boundary_id
         WHERE tb.model_id=? AND tb.organization_id=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    Ok(Architecture {
        elements,
        flows,
        boundaries,
        memberships,
    })
}

/// Architecture ids are global primary keys, while canonical files and templates use readable
/// ids such as `api` or `flow-1`. Applying the same template, or importing one model's export,
/// into a second model therefore collided with the first model's rows and failed with a 500.
/// Ids already owned by another model are replaced with fresh ids here; ids that are free, or
/// that belonged to this model before the rewrite, are kept so a re-import stays stable.
#[derive(Debug, Default)]
struct ArchitectureIdRemap {
    elements: std::collections::HashMap<String, String>,
    flows: std::collections::HashMap<String, String>,
    boundaries: std::collections::HashMap<String, String>,
}

impl ArchitectureIdRemap {
    fn is_empty(&self) -> bool {
        self.elements.is_empty() && self.flows.is_empty() && self.boundaries.is_empty()
    }

    /// Map an id that a threat, candidate, requirement, or link uses to point at an element,
    /// flow, or boundary.
    fn map_reference(&self, id: &str) -> String {
        self.elements
            .get(id)
            .or_else(|| self.flows.get(id))
            .or_else(|| self.boundaries.get(id))
            .cloned()
            .unwrap_or_else(|| id.to_string())
    }

    fn map_references(&self, ids: &mut [String]) {
        for id in ids {
            *id = self.map_reference(id);
        }
    }
}

async fn architecture_id_owned_elsewhere(pool: &DbPool, table: &str, id: &str) -> AppResult<bool> {
    let found: Option<String> = match table {
        "architecture_elements" => {
            crate::sql_scalar!("SELECT id FROM architecture_elements WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "data_flows" => {
            crate::sql_scalar!("SELECT id FROM data_flows WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "trust_boundaries" => {
            crate::sql_scalar!("SELECT id FROM trust_boundaries WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        other => {
            return Err(AppError::Validation(format!(
                "unknown architecture table {other}"
            )))
        }
    };
    Ok(found.is_some())
}

/// Rewrite ids in `body` that another model already owns. Call after this model's own
/// architecture rows have been deleted, so its own ids count as free.
/// Fresh id for an architecture row whose canonical id another model owns. Derived from the
/// target model and the original id, so importing the same file into the same model again keeps
/// the ids (and anything that refers to them) stable. Falls back to a random id if that derived
/// id is itself taken.
async fn fresh_architecture_id(
    pool: &DbPool,
    model_id: &str,
    kind: &str,
    original: &str,
) -> AppResult<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"threat-forge architecture id");
    hasher.update([0]);
    hasher.update(model_id.as_bytes());
    hasher.update([0]);
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(original.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let derived = uuid::Uuid::from_bytes(bytes).to_string();
    let table = match kind {
        "flow" => "data_flows",
        "boundary" => "trust_boundaries",
        _ => "architecture_elements",
    };
    if architecture_id_owned_elsewhere(pool, table, &derived).await? {
        return Ok(new_id());
    }
    Ok(derived)
}

async fn remap_colliding_architecture_ids(
    pool: &DbPool,
    model_id: &str,
    body: &mut ArchitectureWrite,
) -> AppResult<ArchitectureIdRemap> {
    let mut remap = ArchitectureIdRemap::default();
    for element in &body.elements {
        if let Some(id) = element.id.as_deref().filter(|id| !id.is_empty()) {
            if !remap.elements.contains_key(id)
                && architecture_id_owned_elsewhere(pool, "architecture_elements", id).await?
            {
                remap.elements.insert(
                    id.to_string(),
                    fresh_architecture_id(pool, model_id, "element", id).await?,
                );
            }
        }
    }
    for flow in &body.flows {
        if let Some(id) = flow.id.as_deref().filter(|id| !id.is_empty()) {
            if !remap.flows.contains_key(id)
                && architecture_id_owned_elsewhere(pool, "data_flows", id).await?
            {
                remap.flows.insert(
                    id.to_string(),
                    fresh_architecture_id(pool, model_id, "flow", id).await?,
                );
            }
        }
    }
    for boundary in &body.boundaries {
        if let Some(id) = boundary.id.as_deref().filter(|id| !id.is_empty()) {
            if !remap.boundaries.contains_key(id)
                && architecture_id_owned_elsewhere(pool, "trust_boundaries", id).await?
            {
                remap.boundaries.insert(
                    id.to_string(),
                    fresh_architecture_id(pool, model_id, "boundary", id).await?,
                );
            }
        }
    }
    if remap.is_empty() {
        return Ok(remap);
    }
    for element in &mut body.elements {
        if let Some(id) = element.id.as_mut() {
            if let Some(fresh) = remap.elements.get(id.as_str()) {
                *id = fresh.clone();
            }
        }
        for boundary_id in &mut element.boundary_ids {
            if let Some(fresh) = remap.boundaries.get(boundary_id.as_str()) {
                *boundary_id = fresh.clone();
            }
        }
    }
    for flow in &mut body.flows {
        if let Some(id) = flow.id.as_mut() {
            if let Some(fresh) = remap.flows.get(id.as_str()) {
                *id = fresh.clone();
            }
        }
        if let Some(fresh) = remap.elements.get(flow.source_id.as_str()) {
            flow.source_id = fresh.clone();
        }
        if let Some(fresh) = remap.elements.get(flow.target_id.as_str()) {
            flow.target_id = fresh.clone();
        }
    }
    for boundary in &mut body.boundaries {
        if let Some(id) = boundary.id.as_mut() {
            if let Some(fresh) = remap.boundaries.get(id.as_str()) {
                *id = fresh.clone();
            }
        }
        if let Some(parent) = boundary.parent_id.as_mut() {
            if let Some(fresh) = remap.boundaries.get(parent.as_str()) {
                *parent = fresh.clone();
            }
        }
        for member in &mut boundary.member_ids {
            if let Some(fresh) = remap.elements.get(member.as_str()) {
                *member = fresh.clone();
            }
        }
    }
    Ok(remap)
}

/// Point imported security records at the architecture ids this model actually stored.
fn remap_imported_security_references(
    security: &mut crate::canonical::SecurityExport,
    remap: &ArchitectureIdRemap,
) {
    if remap.is_empty() {
        return;
    }
    for threat in &mut security.threats {
        remap.map_references(&mut threat.affected_element_ids);
    }
    if let Some(candidates) = security.candidates.as_mut() {
        for candidate in candidates {
            remap.map_references(&mut candidate.affected_element_ids);
        }
    }
    if let Some(requirements) = security.requirements.as_mut() {
        for requirement in requirements {
            remap.map_references(&mut requirement.element_ids);
        }
    }
    let remap_link = |related_type: &str, related_id: &mut String| {
        if matches!(
            related_type,
            "element"
                | "architecture_element"
                | "flow"
                | "data_flow"
                | "boundary"
                | "trust_boundary"
        ) {
            *related_id = remap.map_reference(related_id);
        }
    };
    if let Some(evidence) = security.evidence.as_mut() {
        for row in evidence {
            if let (Some(related_type), Some(related_id)) =
                (row.related_type.as_deref(), row.related_id.as_mut())
            {
                remap_link(related_type, related_id);
            }
        }
    }
    if let Some(references) = security.references.as_mut() {
        for row in references {
            remap_link(&row.related_type.clone(), &mut row.related_id);
        }
    }
    if let Some(comments) = security.comments.as_mut() {
        for row in comments {
            if let (Some(related_type), Some(related_id)) =
                (row.related_type.as_deref(), row.related_id.as_mut())
            {
                remap_link(related_type, related_id);
            }
        }
    }
}

pub async fn put_architecture(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: ArchitectureWrite,
    allow_locked: bool,
) -> AppResult<Architecture> {
    Ok(
        put_architecture_remapped(pool, ctx, model_id, body, allow_locked)
            .await?
            .0,
    )
}

async fn put_architecture_remapped(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: ArchitectureWrite,
    allow_locked: bool,
) -> AppResult<(Architecture, ArchitectureIdRemap)> {
    let mut body = body;
    let model = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    if model.architecture_locked.as_bool() && !allow_locked {
        return Err(AppError::Locked);
    }
    let ts = now();
    crate::sql!("DELETE FROM data_flows WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql!(
        "DELETE FROM boundary_memberships WHERE boundary_id IN (SELECT id FROM trust_boundaries WHERE model_id=? AND organization_id=?)",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    crate::sql!("DELETE FROM architecture_elements WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM trust_boundaries WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;

    let remap = remap_colliding_architecture_ids(pool, model_id, &mut body).await?;

    let mut placed_elements = Vec::new();
    let mut element_ids = Vec::new();
    for el in &body.elements {
        let id = el.id.clone().unwrap_or_else(new_id);
        element_ids.push(id.clone());
        let x = el.position.as_ref().map(|p| p.x).unwrap_or(80.0);
        let y = el.position.as_ref().map(|p| p.y).unwrap_or(80.0);
        let width = el.size.as_ref().map(|s| s.width).unwrap_or(180.0);
        let height = el.size.as_ref().map(|s| s.height).unwrap_or(72.0);
        crate::sql!(
            "INSERT INTO architecture_elements (id, organization_id, model_id, \"type\", subtype, name, description, position_x, position_y, width, height, tags_json, properties_json, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&el.type_name)
        .bind(&el.subtype)
        .bind(&el.name)
        .bind(&el.description)
        .bind(x)
        .bind(y)
        .bind(width)
        .bind(height)
        .bind(serde_json::to_string(&el.tags)?)
        .bind(el.properties.to_string())
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
        placed_elements.push((id, x, y, width, height, el.boundary_ids.clone()));
    }

    let mut placed_boundaries = Vec::new();
    for boundary in &body.boundaries {
        let id = boundary.id.clone().unwrap_or_else(new_id);
        let x = boundary.position.as_ref().map(|p| p.x).unwrap_or(40.0);
        let y = boundary.position.as_ref().map(|p| p.y).unwrap_or(40.0);
        let width = boundary.size.as_ref().map(|s| s.width).unwrap_or(520.0);
        let height = boundary.size.as_ref().map(|s| s.height).unwrap_or(320.0);
        crate::sql!(
            "INSERT INTO trust_boundaries (id, organization_id, model_id, name, parent_id, position_x, position_y, width, height, properties_json, created_at, updated_at)
             VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&boundary.name)
        .bind(x)
        .bind(y)
        .bind(width)
        .bind(height)
        .bind(boundary.properties.to_string())
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
        placed_boundaries.push((
            id,
            x,
            y,
            width,
            height,
            boundary.member_ids.clone(),
            boundary.parent_id.clone(),
            boundary.properties.get("shape").and_then(Value::as_str) == Some("line"),
        ));
    }
    for (id, _, _, _, _, _, parent_id, _) in &placed_boundaries {
        let Some(parent_id) = parent_id else { continue };
        crate::sql!("UPDATE trust_boundaries SET parent_id=? WHERE id=? AND organization_id=? AND model_id=?")
            .bind(parent_id)
            .bind(id)
            .bind(&ctx.organization_id)
            .bind(model_id)
            .execute(pool)
            .await?;
    }

    let mut memberships = Vec::new();
    for (eid, x, y, width, height, boundary_ids) in &placed_elements {
        let cx = x + width / 2.0;
        let cy = y + height / 2.0;
        for (bid, bx, by, bw, bh, _, _, is_line) in &placed_boundaries {
            if *is_line {
                continue;
            }
            if crate::canonical::point_in_rect(cx, cy, *bx, *by, *bw, *bh) {
                memberships.push((bid.clone(), eid.clone()));
            }
        }
        for bid in boundary_ids {
            memberships.push((bid.clone(), eid.clone()));
        }
    }
    for (bid, _, _, _, _, member_ids, _, _) in &placed_boundaries {
        for eid in member_ids {
            memberships.push((bid.clone(), eid.clone()));
        }
    }
    memberships.sort();
    memberships.dedup();
    for (bid, eid) in &memberships {
        crate::sql!(
            "INSERT INTO boundary_memberships (boundary_id, element_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(bid)
        .bind(eid)
        .execute(pool)
        .await?;
    }
    let membership_rows: Vec<crate::domain::BoundaryMembership> = memberships
        .into_iter()
        .map(
            |(boundary_id, element_id)| crate::domain::BoundaryMembership {
                boundary_id,
                element_id,
            },
        )
        .collect();

    for flow in &body.flows {
        if !element_ids.contains(&flow.source_id) || !element_ids.contains(&flow.target_id) {
            return Err(AppError::Validation("flow source/target must exist".into()));
        }
        let id = flow.id.clone().unwrap_or_else(new_id);
        let mut properties = flow.properties.clone();
        let crosses = flow
            .properties
            .get("crosses_trust_boundary")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || crate::canonical::flow_crosses_memberships(
                &flow.source_id,
                &flow.target_id,
                &membership_rows,
            );
        match &mut properties {
            Value::Object(map) => {
                map.insert("crosses_trust_boundary".into(), json!(crosses));
            }
            _ => properties = json!({ "crosses_trust_boundary": crosses }),
        }
        crate::sql!(
            "INSERT INTO data_flows (id, organization_id, model_id, name, source_id, target_id, protocol, authentication_json, encryption_json, data_ids_json, crosses_trust_boundary, properties_json, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&flow.name)
        .bind(&flow.source_id)
        .bind(&flow.target_id)
        .bind(&flow.protocol)
        .bind(flow.authentication.to_string())
        .bind(flow.encryption.to_string())
        .bind(serde_json::to_string(&flow.data_ids)?)
        .bind(crosses)
        .bind(properties.to_string())
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }

    let architecture = get_architecture(pool, ctx, model_id).await?;
    let mut snapshot = CanonicalModel::from_architecture(
        model_id,
        &model.name,
        model.description.clone(),
        model.environment.clone(),
        serde_json::from_str(&model.tags_json).unwrap_or_default(),
        &architecture,
    );
    snapshot.analysis_policy = Some(AnalysisPolicy::from_json(&model.analysis_policy_json));
    snapshot.profile = Some(crate::canonical::ExportedProfile {
        name: model.profile.clone(),
    });
    snapshot.architecture_locked = Some(model.architecture_locked.as_bool());
    snapshot.status = Some(model.status.clone());
    snapshot.gate_policy = exported_gate_policy(pool, ctx, model_id).await?;
    snapshot.risk_model = Some(v1::default_risk_def(pool, &ctx.organization_id).await?);
    snapshot.risk_model_version =
        Some(v1::default_risk_model_version(pool, &ctx.organization_id).await?);
    snapshot.analysis = exported_analysis(pool, &ctx.organization_id, model_id).await?;
    attach_inventory(pool, &ctx.organization_id, model_id, &mut snapshot).await?;
    attach_domain_summaries(pool, &ctx.organization_id, model_id, &mut snapshot).await?;
    attach_security_export(pool, &ctx.organization_id, model_id, &mut snapshot, true).await?;
    let revision_number: i64 = crate::sql_scalar!(
        "SELECT COALESCE(MAX(revision_number), 0) + 1 FROM model_revisions WHERE model_id = ?",
    )
    .bind(model_id)
    .fetch_one(pool)
    .await?;
    crate::sql!(
        "INSERT INTO model_revisions (id, organization_id, model_id, revision_number, summary, snapshot_json, created_by, created_at)
         VALUES (?, ?, ?, ?, 'architecture save', ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(revision_number)
    .bind(serde_json::to_string(&snapshot)?)
    .bind(&ctx.user_id)
    .bind(ts)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE threat_models SET updated_at=? WHERE id=? AND organization_id=?")
        .bind(now())
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    Ok((architecture, remap))
}

/// Persist a CanonicalModel revision that includes architecture + domain summaries.
pub async fn record_model_revision(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    summary: &str,
) -> AppResult<String> {
    let model = get_model(pool, ctx, model_id).await?;
    let architecture = get_architecture(pool, ctx, model_id).await?;
    let mut snapshot = CanonicalModel::from_architecture(
        model_id,
        &model.name,
        model.description.clone(),
        model.environment.clone(),
        serde_json::from_str(&model.tags_json).unwrap_or_default(),
        &architecture,
    );
    snapshot.analysis_policy = Some(AnalysisPolicy::from_json(&model.analysis_policy_json));
    snapshot.profile = Some(crate::canonical::ExportedProfile {
        name: model.profile.clone(),
    });
    snapshot.architecture_locked = Some(model.architecture_locked.as_bool());
    snapshot.status = Some(model.status.clone());
    snapshot.gate_policy = exported_gate_policy(pool, ctx, model_id).await?;
    snapshot.risk_model = Some(v1::default_risk_def(pool, &ctx.organization_id).await?);
    snapshot.risk_model_version =
        Some(v1::default_risk_model_version(pool, &ctx.organization_id).await?);
    snapshot.analysis = exported_analysis(pool, &ctx.organization_id, model_id).await?;
    attach_inventory(pool, &ctx.organization_id, model_id, &mut snapshot).await?;
    attach_domain_summaries(pool, &ctx.organization_id, model_id, &mut snapshot).await?;
    attach_security_export(pool, &ctx.organization_id, model_id, &mut snapshot, true).await?;
    let revision_id = new_id();
    let revision_number: i64 = crate::sql_scalar!(
        "SELECT COALESCE(MAX(revision_number), 0) + 1 FROM model_revisions WHERE model_id = ?",
    )
    .bind(model_id)
    .fetch_one(pool)
    .await?;
    let ts = now();
    crate::sql!(
        "INSERT INTO model_revisions (id, organization_id, model_id, revision_number, summary, snapshot_json, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&revision_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(revision_number)
    .bind(summary)
    .bind(serde_json::to_string(&snapshot)?)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    Ok(revision_id)
}

async fn attach_domain_summaries(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
    snapshot: &mut CanonicalModel,
) -> AppResult<()> {
    let threats: Vec<(String, String, String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, title, status, severity FROM threats
         WHERE model_id=? AND organization_id=? ORDER BY created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.threats = threats
        .into_iter()
        .map(
            |(id, title, status, severity)| crate::canonical::DomainObjectSummary {
                id,
                title,
                status,
                severity,
                rule_id: None,
            },
        )
        .collect();

    let risks: Vec<(String, String, String, i64)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, title, status, final_score
         FROM risks WHERE model_id=? AND organization_id=? ORDER BY created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.risks = risks
        .into_iter()
        .map(
            |(id, title, status, score)| crate::canonical::DomainObjectSummary {
                id,
                title,
                status,
                severity: score.to_string(),
                rule_id: None,
            },
        )
        .collect();

    let candidates: Vec<(String, String, String, String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, title, status, severity, rule_id FROM threat_candidates
         WHERE model_id=? AND organization_id=? ORDER BY created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.candidates = candidates
        .into_iter()
        .map(
            |(id, title, status, severity, rule_id)| crate::canonical::DomainObjectSummary {
                id,
                title,
                status,
                severity,
                rule_id: Some(rule_id),
            },
        )
        .collect();

    let controls: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, control_id, status, owner FROM control_implementations
         WHERE model_id=? AND organization_id=? ORDER BY created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.controls = controls
        .into_iter()
        .map(
            |(id, control_id, status, owner)| crate::canonical::DomainObjectSummary {
                id,
                title: control_id,
                status,
                severity: owner.unwrap_or_default(),
                rule_id: None,
            },
        )
        .collect();

    let findings: Vec<(String, String, String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, title, status, severity FROM findings
         WHERE model_id=? AND organization_id=? ORDER BY created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.findings = findings
        .into_iter()
        .map(
            |(id, title, status, severity)| crate::canonical::DomainObjectSummary {
                id,
                title,
                status,
                severity,
                rule_id: None,
            },
        )
        .collect();

    let remediations: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT r.id, r.title, r.status, r.assignee
         FROM remediation_tasks r
         INNER JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
         WHERE f.model_id=? AND r.organization_id=?
         ORDER BY r.created_at",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    snapshot.remediations = remediations
        .into_iter()
        .map(
            |(id, title, status, assignee)| crate::canonical::DomainObjectSummary {
                id,
                title,
                status,
                severity: assignee.unwrap_or_default(),
                rule_id: None,
            },
        )
        .collect();
    Ok(())
}

/// The release policy as export and revision snapshots carry it: the stored policy when the
/// model has one of its own, or null when the platform defaults are in force. A stored value
/// that no longer parses reads as the defaults, the way the gate itself reads it.
async fn exported_gate_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Option<Option<gate_engine::GatePolicy>>> {
    let raw: Option<Option<String>> = crate::sql_scalar!(
        "SELECT gate_policy_json FROM threat_models WHERE id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let stored = raw
        .flatten()
        .and_then(|json| serde_json::from_str::<gate_engine::GatePolicy>(&json).ok());
    Ok(Some(stored))
}

/// The latest analysis run as export and revision snapshots carry it: the same rule the stored
/// technical and executive reports use (ORDER BY created_at DESC, first row). Omitted when the
/// model has never been analyzed. Import and snapshot restore do not write analysis runs back.
async fn exported_analysis(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<Option<crate::canonical::ExportedAnalysis>> {
    let row: Option<(String, Option<String>)> = crate::sql_as!(
        (String, Option<String>),
        "SELECT id, rule_pack_version FROM analysis_runs
         WHERE model_id=? AND organization_id=?
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id, pack)| crate::canonical::ExportedAnalysis {
        id,
        rule_pack_version: pack
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "n/a".into()),
    }))
}

pub async fn canonical_for_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<CanonicalModel> {
    let model = get_model(pool, ctx, model_id).await?;
    let architecture = get_architecture(pool, ctx, model_id).await?;
    let mut canonical = CanonicalModel::from_architecture(
        &model.id,
        &model.name,
        model.description,
        model.environment,
        serde_json::from_str(&model.tags_json).unwrap_or_default(),
        &architecture,
    );
    canonical.analysis_policy = Some(AnalysisPolicy::from_json(&model.analysis_policy_json));
    canonical.profile = Some(crate::canonical::ExportedProfile {
        name: model.profile.clone(),
    });
    canonical.architecture_locked = Some(model.architecture_locked.as_bool());
    canonical.status = Some(model.status.clone());
    canonical.gate_policy = exported_gate_policy(pool, ctx, model_id).await?;
    canonical.risk_model = Some(v1::default_risk_def(pool, &ctx.organization_id).await?);
    canonical.risk_model_version =
        Some(v1::default_risk_model_version(pool, &ctx.organization_id).await?);
    canonical.analysis = exported_analysis(pool, &ctx.organization_id, model_id).await?;
    canonical.project_id = Some(model.project_id.clone());
    canonical.project_name =
        crate::sql_scalar!("SELECT name FROM projects WHERE id=? AND organization_id=?")
            .bind(&model.project_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    attach_inventory(pool, &ctx.organization_id, model_id, &mut canonical).await?;
    attach_domain_summaries(pool, &ctx.organization_id, model_id, &mut canonical).await?;
    attach_security_export(pool, &ctx.organization_id, model_id, &mut canonical, false).await?;
    Ok(canonical)
}

/// Carry stored inventory security fields into analysis, exports, and revision snapshots.
/// Unset optional fields are omitted so the exported document matches the canonical schema.
fn add_inventory_security_fields(value: &mut Value, fields: [(&str, Option<&str>); 4]) {
    for (key, field) in fields {
        if let Some(field) = field.filter(|field| !field.is_empty()) {
            value[key] = json!(field);
        }
    }
}

async fn attach_inventory(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
    canonical: &mut CanonicalModel,
) -> AppResult<()> {
    let assets = crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    canonical.assets = assets
        .iter()
        .map(|asset| {
            let properties: Value =
                serde_json::from_str(&asset.properties_json).unwrap_or_else(|_| json!({}));
            let element_ids = properties
                .get("element_ids")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let mut value = json!({
                "id": asset.id,
                "name": asset.name,
                "description": asset.description,
                "classification": asset.classification,
                "element_ids": element_ids,
                "properties": properties,
            });
            add_inventory_security_fields(
                &mut value,
                [
                    ("asset_class", asset.asset_class.as_deref()),
                    ("confidentiality", asset.confidentiality.as_deref()),
                    ("integrity", asset.integrity.as_deref()),
                    ("availability", asset.availability.as_deref()),
                ],
            );
            value
        })
        .collect();
    let data = crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    canonical.data = data
        .iter()
        .map(|row| {
            let properties: Value =
                serde_json::from_str(&row.properties_json).unwrap_or_else(|_| json!({}));
            let element_ids = properties
                .get("element_ids")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let mut value = json!({
                "id": row.id,
                "name": row.name,
                "classification": row.classification,
                "sensitivity": row.sensitivity,
                "element_ids": element_ids,
                "properties": properties,
            });
            add_inventory_security_fields(
                &mut value,
                [
                    ("asset_class", row.asset_class.as_deref()),
                    ("confidentiality", row.confidentiality.as_deref()),
                    ("integrity", row.integrity.as_deref()),
                    ("availability", row.availability.as_deref()),
                ],
            );
            value
        })
        .collect();
    Ok(())
}

async fn attach_security_export(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
    canonical: &mut CanonicalModel,
    complete: bool,
) -> AppResult<()> {
    let threats = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let scenarios = crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s
         JOIN threats t ON t.id = s.threat_id AND t.organization_id = s.organization_id
         WHERE t.model_id=? AND s.organization_id=?
         ORDER BY s.created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let risks = crate::sql_as!(
        Risk,
        "SELECT * FROM risks WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let controls = crate::sql_as!(ControlImplementation,
        "SELECT * FROM control_implementations WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let findings = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let remediations = crate::sql_as!(
        RemediationTask,
        "SELECT r.* FROM remediation_tasks r
         JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
         WHERE f.model_id=? AND r.organization_id=?
         ORDER BY r.created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let evidence = crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let references =
        crate::sql_as!(ModelReference,
        "SELECT * FROM references_table WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
        .bind(model_id)
        .bind(organization_id)
        .fetch_all(pool)
        .await?;
    let candidates = crate::sql_as!(ThreatCandidate,
        "SELECT * FROM threat_candidates WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let rule_exceptions =
        crate::sql_as!(RuleException,
        "SELECT * FROM rule_exceptions WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
        .bind(model_id)
        .bind(organization_id)
        .fetch_all(pool)
        .await?;
    let treatments = crate::sql_as!(
        RiskTreatment,
        "SELECT t.* FROM risk_treatments t
         JOIN risks r ON r.id = t.risk_id AND r.organization_id = t.organization_id
         WHERE r.model_id=? AND t.organization_id=?
         ORDER BY t.created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    #[derive(sqlx::FromRow)]
    struct VerificationRow {
        id: String,
        implementation_id: String,
        result: String,
        notes: Option<String>,
    }
    let verifications = crate::sql_as!(
        VerificationRow,
        "SELECT v.id, v.implementation_id, v.result, v.notes
         FROM verifications v
         JOIN control_implementations c
           ON c.id = v.implementation_id AND c.organization_id = v.organization_id
         WHERE c.model_id=? AND v.organization_id=?
         ORDER BY v.created_at",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let comments =
        crate::sql_as!(ModelComment,
        "SELECT * FROM model_comments WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
        .bind(model_id)
        .bind(organization_id)
        .fetch_all(pool)
        .await?;
    let requirements =
        crate::sql_as!(SecurityRequirement,
        "SELECT * FROM security_requirements WHERE model_id=? AND organization_id=? ORDER BY code",
    )
        .bind(model_id)
        .bind(organization_id)
        .fetch_all(pool)
        .await?;
    let portable_evidence: Vec<_> = evidence
        .iter()
        .filter(|row| row.kind != "file" && row.storage_ref.as_deref().unwrap_or("").is_empty())
        .cloned()
        .collect();
    if !complete
        && threats.is_empty()
        && scenarios.is_empty()
        && risks.is_empty()
        && controls.is_empty()
        && findings.is_empty()
        && remediations.is_empty()
        && portable_evidence.is_empty()
        && references.is_empty()
        && candidates.is_empty()
        && rule_exceptions.is_empty()
        && treatments.is_empty()
        && verifications.is_empty()
        && comments.is_empty()
    {
        canonical.security = None;
        return Ok(());
    }
    let mut exported_controls = Vec::with_capacity(controls.len());
    for control in &controls {
        let threat_ids: Vec<String> = crate::sql_scalar!(
            "SELECT threat_id FROM threat_controls WHERE control_implementation_id=? ORDER BY threat_id",
        )
        .bind(&control.id)
        .fetch_all(pool)
        .await?;
        exported_controls.push(crate::canonical::ExportedControl {
            id: control.id.clone(),
            control_id: control.control_id.clone(),
            status: control.status.clone(),
            owner: control.owner.clone(),
            notes: control.notes.clone(),
            threat_ids,
        });
    }
    canonical.security = Some(crate::canonical::SecurityExport {
        threats: threats
            .into_iter()
            .map(|threat| crate::canonical::ExportedThreat {
                id: threat.id,
                title: threat.title,
                description: threat.description,
                status: threat.status,
                severity: threat.severity,
                stride: threat.stride,
                library_id: threat.library_id,
                candidate_id: threat.candidate_id,
                generated_by: threat.generated_by,
                affected_element_ids: serde_json::from_str(&threat.affected_element_ids_json)
                    .unwrap_or_default(),
                taxonomy: serde_json::from_str(&threat.taxonomy_json).unwrap_or_default(),
            })
            .collect(),
        scenarios: scenarios
            .into_iter()
            .map(|scenario| crate::canonical::ExportedScenario {
                id: scenario.id,
                threat_id: scenario.threat_id,
                title: scenario.title,
                description: scenario.description,
                actor: scenario.actor,
            })
            .collect(),
        risks: risks
            .into_iter()
            .map(|risk| crate::canonical::ExportedRisk {
                id: risk.id,
                title: risk.title,
                status: risk.status,
                threat_id: risk.threat_id,
                scenario_id: risk.scenario_id,
                scoring_method: risk.scoring_method,
                calculated_breakdown: parse_risk_breakdown(&risk.calculated_breakdown_json),
                calculated_score: risk.calculated_score,
                final_score: risk.final_score,
                override_breakdown: risk
                    .override_breakdown_json
                    .as_deref()
                    .and_then(parse_risk_breakdown),
                override_score: risk.override_score,
                override_reason: risk.override_reason,
                original_scoring_method: risk.original_scoring_method,
                original_breakdown: risk
                    .original_breakdown_json
                    .as_deref()
                    .and_then(parse_risk_breakdown),
                original_score: risk.original_score,
                rescored_by: risk.rescored_by,
                rescored_at: risk.rescored_at,
            })
            .collect(),
        controls: exported_controls,
        findings: Some(
            findings
                .into_iter()
                .map(|row| crate::canonical::ExportedFinding {
                    id: row.id,
                    title: row.title,
                    status: row.status,
                    severity: row.severity,
                    source: row.source,
                    fingerprint: row.fingerprint,
                    threat_id: row.threat_id,
                    risk_id: row.risk_id,
                })
                .collect(),
        ),
        remediations: Some(
            remediations
                .into_iter()
                .map(|row| crate::canonical::ExportedRemediation {
                    id: row.id,
                    finding_id: row.finding_id,
                    title: row.title,
                    status: row.status,
                    assignee: row.assignee,
                    due_at: row.due_at,
                })
                .collect(),
        ),
        evidence: Some(
            portable_evidence
                .into_iter()
                .map(|row| crate::canonical::ExportedEvidence {
                    id: row.id,
                    kind: row.kind,
                    title: row.title,
                    body: row.body,
                    url: row.url,
                    related_type: row.related_type,
                    related_id: row.related_id,
                })
                .collect(),
        ),
        references: Some(
            references
                .into_iter()
                .filter_map(|row| {
                    let title = row.title.unwrap_or_default();
                    let url = row.url.unwrap_or_default();
                    if title.is_empty() || url.is_empty() {
                        return None;
                    }
                    Some(crate::canonical::ExportedReference {
                        id: row.id,
                        related_type: row.related_type,
                        related_id: row.related_id,
                        title,
                        url,
                    })
                })
                .collect(),
        ),
        candidates: Some(
            candidates
                .into_iter()
                .map(|row| crate::canonical::ExportedCandidate {
                    id: row.id,
                    rule_id: row.rule_id,
                    rule_version: row.rule_version,
                    rule_pack_version: row.rule_pack_version,
                    library_id: row.library_id,
                    fingerprint: row.fingerprint,
                    title: row.title,
                    status: row.status,
                    severity: row.severity,
                    confidence: row.confidence,
                    generated_by: row.generated_by,
                    affected_element_ids: serde_json::from_str(&row.affected_element_ids_json)
                        .unwrap_or_default(),
                    evidence: serde_json::from_str(&row.evidence_json).unwrap_or(json!({})),
                    recommendations: serde_json::from_str(&row.recommendations_json)
                        .unwrap_or(json!([])),
                    explanation: serde_json::from_str(&row.explanation_json).unwrap_or(json!({})),
                    taxonomy: serde_json::from_str(&row.taxonomy_json).unwrap_or_default(),
                    assignee: row.assignee,
                    suppression_reason: row.suppression_reason,
                    suppression_expires_at: row.suppression_expires_at,
                })
                .collect(),
        ),
        rule_exceptions: Some(
            rule_exceptions
                .into_iter()
                .map(|row| crate::canonical::ExportedRuleException {
                    id: row.id,
                    rule_id: row.rule_id,
                    reason: row.reason,
                    expires_at: row.expires_at,
                })
                .collect(),
        ),
        treatments: Some(
            treatments
                .into_iter()
                .map(|row| crate::canonical::ExportedTreatment {
                    id: row.id,
                    risk_id: row.risk_id,
                    strategy: row.strategy,
                    status: row.status,
                    notes: row.notes,
                    accept_expires_at: row
                        .accept_expires_at
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_string),
                })
                .collect(),
        ),
        verifications: Some(
            verifications
                .into_iter()
                .map(|row| crate::canonical::ExportedVerification {
                    id: row.id,
                    implementation_id: row.implementation_id,
                    result: row.result,
                    notes: row.notes,
                })
                .collect(),
        ),
        comments: Some(
            comments
                .into_iter()
                .map(|row| crate::canonical::ExportedComment {
                    id: row.id,
                    author_id: row.author_id,
                    body: row.body,
                    related_type: row.related_type,
                    related_id: row.related_id,
                })
                .collect(),
        ),
        requirements: Some(
            requirements
                .into_iter()
                .map(|row| crate::canonical::ExportedRequirement {
                    element_ids: serde_json::from_str(&row.element_ids_json).unwrap_or_default(),
                    id: row.id,
                    code: row.code,
                    title: row.title,
                    statement: row.statement,
                    rationale: row.rationale,
                    status: row.status,
                    priority: row.priority,
                    threat_id: row.threat_id,
                    control_implementation_id: row.control_implementation_id,
                    verification_method: row.verification_method,
                    verification_procedure: row.verification_procedure,
                })
                .collect(),
        ),
    });
    Ok(())
}

pub async fn validate(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ValidationIssue>> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let model = canonical_for_model(pool, ctx, model_id).await?;
    Ok(engines::validate(&model))
}

pub async fn enqueue_analysis(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    wait: bool,
) -> AppResult<AnalysisRun> {
    let _ = get_model_for(&state.pool, ctx, model_id, Permission::AnalysisRun).await?;
    enqueue_triggered_analysis(&state.pool, ctx, model_id, wait, "api", None).await
}

pub async fn put_analysis_policy(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    policy: AnalysisPolicy,
) -> AppResult<AnalysisPolicy> {
    let _ = get_model_for(&state.pool, ctx, model_id, Permission::AnalysisRun).await?;
    if let Some(hours) = policy.schedule_hours {
        if !(1..=168).contains(&hours) {
            return Err(AppError::Validation(
                "schedule_hours must be between 1 and 168".into(),
            ));
        }
    }
    let json = policy
        .to_json()
        .map_err(|err| AppError::Internal(err.to_string()))?;
    crate::sql!(
        "UPDATE threat_models SET analysis_policy_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&json)
    .bind(now())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .execute(&state.pool)
    .await?;
    cancel_scheduled_analysis(&state.pool, &ctx.organization_id, model_id).await?;
    if let Some(hours) = policy.schedule_hours {
        let available = (chrono::Utc::now() + chrono::Duration::hours(hours))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        enqueue_triggered_analysis(
            &state.pool,
            ctx,
            model_id,
            false,
            "scheduled",
            Some(available.as_str()),
        )
        .await?;
    }
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "analysis_policy",
        None,
        json!({
            "on_save": policy.on_save,
            "on_publish": policy.on_publish,
            "schedule_hours": policy.schedule_hours,
        }),
    )
    .await?;
    Ok(policy)
}

pub async fn maybe_policy_analysis(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    trigger: &str,
) -> AppResult<Option<AnalysisRun>> {
    let model = get_model(&state.pool, ctx, model_id).await?;
    let policy = AnalysisPolicy::from_json(&model.analysis_policy_json);
    if !policy.enables(trigger) {
        return Ok(None);
    }
    if has_claimable_analysis(&state.pool, &ctx.organization_id, model_id).await? {
        return Ok(None);
    }
    Ok(Some(
        enqueue_triggered_analysis(&state.pool, ctx, model_id, false, trigger, None).await?,
    ))
}

async fn enqueue_triggered_analysis(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    wait: bool,
    trigger: &str,
    available_at: Option<&str>,
) -> AppResult<AnalysisRun> {
    let model = get_model(pool, ctx, model_id).await?;
    let pack_version =
        crate::engines::rule::rule_pack_version_for_profile(model.profile.as_deref());
    let risk_model_version = v1::default_risk_model_version(pool, &ctx.organization_id).await?;
    let run_id = new_id();
    let ts = now();
    // Persist the run before enqueueing so workers never claim a job whose
    // analysis_run row is still missing (which left runs stuck in `queued`).
    crate::sql!(
        "INSERT INTO analysis_runs (id, organization_id, model_id, job_id, status, trigger, rule_pack_version, risk_model_version, summary_json, created_by, created_at)
         VALUES (?, ?, ?, NULL, 'queued', ?, ?, ?, '{}', ?, ?)",
    )
    .bind(&run_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(trigger)
    .bind(&pack_version)
    .bind(&risk_model_version)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    let payload = json!({"model_id": model_id, "analysis_run_id": run_id, "organization_id": ctx.organization_id, "user_id": ctx.user_id, "trigger": trigger});
    let job = crate::jobs::enqueue_at(
        pool,
        Some(&ctx.organization_id),
        "analysis",
        payload,
        Some(&ctx.user_id),
        available_at,
    )
    .await?;
    crate::sql!("UPDATE analysis_runs SET job_id=? WHERE id=? AND organization_id=?")
        .bind(&job.id)
        .bind(&run_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if wait {
        let _ = crate::jobs::wait_for(pool, &job.id, std::time::Duration::from_secs(15)).await?;
    }
    get_analysis_run(pool, ctx, &run_id).await
}

async fn has_claimable_analysis(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<bool> {
    let ts = now();
    let found: Option<String> = crate::sql_scalar!(
        "SELECT ar.id FROM analysis_runs ar
         LEFT JOIN jobs j ON j.id = ar.job_id
         WHERE ar.model_id = ? AND ar.organization_id = ?
           AND ar.status IN ('queued', 'running')
           AND (
             ar.status = 'running'
             OR j.id IS NULL
             OR (j.status IN ('pending', 'queued', 'running') AND j.available_at <= ?)
           )
         LIMIT 1",
    )
    .bind(model_id)
    .bind(organization_id)
    .bind(&ts)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

async fn cancel_scheduled_analysis(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<()> {
    let ts = now();
    let job_ids: Vec<String> = crate::sql_scalar!(
        "SELECT job_id FROM analysis_runs
         WHERE model_id=? AND organization_id=? AND trigger='scheduled' AND status='queued' AND job_id IS NOT NULL",
    )
    .bind(model_id)
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    for job_id in job_ids {
        crate::sql!(
            "UPDATE jobs SET status='canceled', updated_at=? WHERE id=? AND organization_id=? AND status IN ('pending', 'queued')",
        )
        .bind(&ts)
        .bind(&job_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    }
    crate::sql!(
        "UPDATE analysis_runs SET status='canceled', completed_at=?
         WHERE model_id=? AND organization_id=? AND trigger='scheduled' AND status='queued'",
    )
    .bind(&ts)
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn maybe_reschedule_scheduled(
    state: &AppState,
    model_id: &str,
    org_id: &str,
    user_id: &str,
    run_id: &str,
) -> AppResult<()> {
    let trigger: Option<String> =
        crate::sql_scalar!("SELECT trigger FROM analysis_runs WHERE id=? AND organization_id=?")
            .bind(run_id)
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await?;
    if trigger.as_deref() != Some("scheduled") {
        return Ok(());
    }
    let raw: Option<String> = crate::sql_scalar!(
        "SELECT analysis_policy_json FROM threat_models WHERE id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;
    let policy = AnalysisPolicy::from_json(raw.as_deref().unwrap_or(""));
    let Some(hours) = policy.schedule_hours else {
        return Ok(());
    };
    let ctx = TenantCtx {
        organization_id: org_id.to_string(),
        user_id: user_id.to_string(),
        email: String::new(),
        display_name: String::new(),
        role: "owner".into(),
        permissions: ["analysis.run".into(), "model.read".into(), "admin.*".into()]
            .into_iter()
            .collect(),
        request_id: new_id(),
    };
    let available = (chrono::Utc::now() + chrono::Duration::hours(hours))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    enqueue_triggered_analysis(
        &state.pool,
        &ctx,
        model_id,
        false,
        "scheduled",
        Some(available.as_str()),
    )
    .await?;
    Ok(())
}

pub async fn get_analysis_run(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<AnalysisRun> {
    let run = crate::sql_as!(
        AnalysisRun,
        "SELECT * FROM analysis_runs WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("analysis run".into()))?;
    let _ = get_model(pool, ctx, &run.model_id).await?;
    Ok(run)
}

pub async fn read_job(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<crate::domain::Job> {
    let job = crate::jobs::get(pool, id).await?;
    if job.organization_id.as_deref() != Some(ctx.organization_id.as_str()) {
        return Err(AppError::NotFound("job".into()));
    }
    let payload: Value = serde_json::from_str(&job.payload_json).unwrap_or_else(|_| json!({}));
    if let Some(model_id) = payload.get("model_id").and_then(|value| value.as_str()) {
        let _ = get_model(pool, ctx, model_id).await?;
        return Ok(job);
    }
    ctx.require(Permission::ModelRead)?;
    Ok(job)
}

pub async fn list_analysis_results(
    pool: &DbPool,
    ctx: &TenantCtx,
    run_id: &str,
) -> AppResult<Vec<AnalysisResult>> {
    let _ = get_analysis_run(pool, ctx, run_id).await?;
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        payload_json: String,
    }
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, payload_json FROM analysis_results
         WHERE analysis_run_id=? AND organization_id=?
         ORDER BY rowid",
        )
        .as_ref(),
    )
    .bind(run_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let mut results = Vec::with_capacity(rows.len());
    for row in rows {
        let payload: Value = serde_json::from_str(&row.payload_json).unwrap_or_else(|_| json!({}));
        results.push(AnalysisResult {
            id: row.id,
            analysis_run_id: run_id.to_string(),
            rule_id: payload
                .get("rule_id")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            title: payload
                .get("title")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            severity: payload
                .get("severity")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            fingerprint: payload
                .get("fingerprint")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string(),
            disposition: payload
                .get("disposition")
                .and_then(|value| value.as_str())
                .unwrap_or("recorded")
                .to_string(),
        });
    }
    Ok(results)
}

pub async fn list_analysis_runs(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<AnalysisRun>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(AnalysisRun,
        "SELECT * FROM analysis_runs WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn run_analysis_job(
    state: &AppState,
    model_id: &str,
    org_id: &str,
    user_id: &str,
    run_id: &str,
) -> AppResult<Vec<CandidateHit>> {
    let ctx = TenantCtx {
        organization_id: org_id.to_string(),
        user_id: user_id.to_string(),
        email: String::new(),
        display_name: String::new(),
        role: "owner".into(),
        permissions: ["analysis.run".into(), "model.read".into(), "admin.*".into()]
            .into_iter()
            .collect(),
        request_id: new_id(),
    };
    let started =
        crate::sql!("UPDATE analysis_runs SET status='running' WHERE id=? AND organization_id=?")
            .bind(run_id)
            .bind(org_id)
            .execute(&state.pool)
            .await?;
    if started.rows_affected() == 0 {
        return Err(AppError::NotFound(format!("analysis run {run_id}")));
    }
    let canonical = canonical_for_model(&state.pool, &ctx, model_id).await?;
    let model = get_model(&state.pool, &ctx, model_id).await?;
    let profile = model.profile.as_deref();
    let mut rules = crate::engines::rule::rules_for_profile(profile);
    let org_rules = load_published_org_rules(&state.pool, org_id).await?;
    let mut pack_version = crate::engines::rule::rule_pack_version_for_profile(profile);
    if !org_rules.is_empty() {
        pack_version = format!("{pack_version}+org@published");
        rules.extend(org_rules);
    }
    let issues = engines::validate(&canonical);
    if engines::validation::has_errors(&issues) {
        crate::sql!(
            "UPDATE analysis_runs SET status='failed', summary_json=?, completed_at=? WHERE id=?",
        )
        .bind(json!({"issues": issues}).to_string())
        .bind(now())
        .bind(run_id)
        .execute(&state.pool)
        .await?;
        if let Err(err) = maybe_reschedule_scheduled(state, model_id, org_id, user_id, run_id).await
        {
            tracing::warn!(error = %err, "failed to reschedule analysis policy");
        }
        return Err(AppError::Validation("model has validation errors".into()));
    }
    let hits = engines::analyze_with_rules(&canonical, &rules).map_err(AppError::Internal)?;
    let excepted = active_exception_rule_ids(&state.pool, org_id, model_id).await?;
    let ts = now();
    for hit in &hits {
        let disposition = if excepted.contains(hit.rule_id.as_str()) {
            "skipped_exception"
        } else {
            "recorded"
        };
        let payload = json!({
            "rule_id": hit.rule_id,
            "title": hit.title,
            "severity": hit.severity,
            "fingerprint": hit.fingerprint,
            "disposition": disposition,
        });
        crate::sql!(
            "INSERT INTO analysis_results (id, organization_id, analysis_run_id, payload_json)
             VALUES (?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(org_id)
        .bind(run_id)
        .bind(payload.to_string())
        .execute(&state.pool)
        .await?;
    }
    let skipped_by_exception = hits
        .iter()
        .filter(|hit| excepted.contains(hit.rule_id.as_str()))
        .count();
    let hits: Vec<_> = hits
        .into_iter()
        .filter(|hit| !excepted.contains(hit.rule_id.as_str()))
        .collect();
    let mut library_tax: std::collections::HashMap<String, Vec<crate::domain::TaxonomyMapping>> =
        std::collections::HashMap::new();
    for hit in &hits {
        let library_maps = if let Some(lib) = hit.library_id.as_deref() {
            if let Some(cached) = library_tax.get(lib) {
                cached.clone()
            } else {
                let raw = library_taxonomy_json(&state.pool, org_id, Some(lib)).await?;
                let parsed: Vec<crate::domain::TaxonomyMapping> =
                    serde_json::from_str(&raw).unwrap_or_default();
                library_tax.insert(lib.to_string(), parsed.clone());
                parsed
            }
        } else {
            Vec::new()
        };
        let taxonomy = crate::domain::merge_taxonomy(&library_maps, &hit.taxonomy);
        let taxonomy_json = serde_json::to_string(&taxonomy)?;
        // Refresh stored evidence on pending rows, including a suppression whose expiry has
        // passed: the Review tab shows that candidate again, so stale evidence from the earlier
        // suppress window would mislead the reviewer. Accepted/rejected/still-suppressed rows
        // keep the evidence they were reviewed with.
        let pending = pending_candidate_sql("threat_candidates");
        let today = ts[..10].to_string();
        let upsert_sql = format!(
            "INSERT INTO threat_candidates (id, organization_id, model_id, analysis_run_id, rule_id, rule_version, rule_pack_version, library_id, fingerprint, title, status, severity, confidence, generated_by, affected_element_ids_json, evidence_json, recommendations_json, explanation_json, taxonomy_json, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?, 'rule_engine', ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(model_id, fingerprint) DO UPDATE SET
                analysis_run_id=excluded.analysis_run_id,
                rule_pack_version=excluded.rule_pack_version,
                evidence_json=excluded.evidence_json,
                explanation_json=excluded.explanation_json,
                taxonomy_json=excluded.taxonomy_json,
                updated_at=excluded.updated_at
             WHERE {pending}"
        );
        crate::sql!(&upsert_sql)
            .bind(new_id())
            .bind(org_id)
            .bind(model_id)
            .bind(run_id)
            .bind(&hit.rule_id)
            .bind(&hit.rule_version)
            .bind(&pack_version)
            .bind(&hit.library_id)
            .bind(&hit.fingerprint)
            .bind(&hit.title)
            .bind(&hit.severity)
            .bind(hit.confidence)
            .bind(serde_json::to_string(&hit.affected_element_ids)?)
            .bind(hit.evidence.to_string())
            .bind(serde_json::to_string(&hit.recommendations)?)
            .bind(hit.explanation.to_string())
            .bind(&taxonomy_json)
            .bind(&ts)
            .bind(&ts)
            .bind(&today)
            .bind(&ts)
            .execute(&state.pool)
            .await?;
    }
    // Record the workspace revision this analysis read, so a later change can be reported as a
    // reason to model again instead of silently making the model stale.
    let analyzed_revision: Option<String> = crate::sql_scalar!(
        "SELECT id FROM model_revisions WHERE model_id=? ORDER BY revision_number DESC LIMIT 1",
    )
    .bind(model_id)
    .fetch_optional(&state.pool)
    .await?;
    crate::sql!(
        "UPDATE analysis_runs SET status='succeeded', summary_json=?, rule_pack_version=?, revision_id=?, completed_at=? WHERE id=?",
    )
        .bind(
            json!({
                "candidates": hits.len(),
                "skipped_by_exception": skipped_by_exception,
                "issues": issues,
                "profile": profile
            })
            .to_string(),
        )
    .bind(&pack_version)
    .bind(&analyzed_revision)
    .bind(now())
    .bind(run_id)
    .execute(&state.pool)
    .await?;
    if let Err(err) = maybe_reschedule_scheduled(state, model_id, org_id, user_id, run_id).await {
        tracing::warn!(error = %err, "failed to reschedule analysis policy");
    }
    Ok(hits)
}

/// SQL predicate for a candidate that is waiting for review, on alias `alias`.
///
/// A suppression carries an optional `suppression_expires_at`, the same shelf life a rule
/// exception has. Once that moment has passed the suppression no longer holds, so the candidate
/// is pending review again even though its stored status still reads `suppressed`. A date-only
/// expiry (`YYYY-MM-DD`) lasts through that day, matching acceptance review dates; a timestamp
/// expires once it is at or before now. Binds: today (`YYYY-MM-DD`), then now (RFC3339 UTC).
pub(crate) fn pending_candidate_sql(alias: &str) -> String {
    let prefix = if alias.is_empty() {
        String::new()
    } else {
        format!("{alias}.")
    };
    format!(
        "({prefix}status = 'candidate' OR ({prefix}status = 'suppressed'            AND NULLIF(TRIM({prefix}suppression_expires_at), '') IS NOT NULL            AND ((LENGTH(TRIM({prefix}suppression_expires_at)) = 10                  AND SUBSTR(TRIM({prefix}suppression_expires_at), 1, 10) < ?)                 OR (LENGTH(TRIM({prefix}suppression_expires_at)) <> 10                  AND TRIM({prefix}suppression_expires_at) <= ?))))"
    )
}

fn candidate_awaits_review(candidate: &crate::domain::ThreatCandidate) -> bool {
    if candidate.status == "candidate" {
        return true;
    }
    if candidate.status != "suppressed" {
        return false;
    }
    let now = now();
    let today = now[..10].to_string();
    suppression_has_expired(candidate.suppression_expires_at.as_deref(), &today, &now)
}

/// Rust twin of [`pending_candidate_sql`] for rows already loaded.
pub(crate) fn suppression_has_expired(expires_at: Option<&str>, today: &str, now: &str) -> bool {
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

/// A candidate whose suppression has run out is shown as pending review again, so the Review
/// tab, reports, and the Findings Center agree. The stored suppression reason and expiry stay
/// on the row as the record of the earlier decision.
pub(crate) fn reopen_expired_suppression(candidate: &mut crate::domain::ThreatCandidate) {
    if candidate.status == "suppressed" {
        let now = now();
        let today = now[..10].to_string();
        if suppression_has_expired(candidate.suppression_expires_at.as_deref(), &today, &now) {
            candidate.status = "candidate".into();
        }
    }
}

/// Suppression expiry accepts a `YYYY-MM-DD` date or an RFC3339 timestamp, stored normalized.
fn normalize_suppression_expiry(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw.len() == 10 && chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d").is_ok() {
        return Ok(Some(raw.to_string()));
    }
    let parsed = chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| {
        AppError::Validation("expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp".into())
    })?;
    Ok(Some(
        parsed
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    ))
}

async fn active_exception_rule_ids(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<std::collections::HashSet<String>> {
    let ts = now();
    let rows: Vec<String> = crate::sql_scalar!(&format!(
        "SELECT rule_id FROM rule_exceptions
         WHERE model_id=? AND organization_id=?
           AND {ACTIVE_EXCEPTION_SQL}"
    ),)
    .bind(model_id)
    .bind(organization_id)
    .bind(&ts[..10])
    .bind(&ts)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Acceptance review dates are compared with today as text (`accept_expires_at < today`), so an
/// unrecognized value such as `next year` never compares as past and the acceptance would stay
/// closed forever. Accept the same two forms as suppression and rule exception expiry, and keep
/// the value as written (trimmed): converting an RFC3339 timestamp with an offset to UTC could
/// move it across a day boundary and change whether the acceptance has expired.
pub(crate) fn normalize_acceptance_expiry(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw.len() == 10 && chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d").is_ok() {
        return Ok(Some(raw.to_string()));
    }
    if chrono::DateTime::parse_from_rfc3339(raw).is_ok() {
        return Ok(Some(raw.to_string()));
    }
    Err(AppError::Validation(
        "accept_expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp".into(),
    ))
}

/// Rule exception expiry accepts a `YYYY-MM-DD` date (valid through that UTC day, like a
/// suppression expiry) or an RFC3339 timestamp. A date is stored as written.
pub(crate) fn normalize_exception_expiry(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw.len() == 10 && chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d").is_ok() {
        return Ok(Some(raw.to_string()));
    }
    let parsed = chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| {
        AppError::Validation("expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp".into())
    })?;
    Ok(Some(
        parsed
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    ))
}

pub async fn list_rule_exceptions(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<RuleException>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(RuleException,
        "SELECT * FROM rule_exceptions WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_rule_exception(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateRuleException,
) -> AppResult<RuleException> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ThreatReview).await?;
    let rule_id = body.rule_id.trim();
    if rule_id.is_empty() || rule_id.len() > 200 {
        return Err(AppError::Validation(
            "rule_id is required and must be at most 200 characters".into(),
        ));
    }
    let reason = body.reason.trim();
    if reason.is_empty() || reason.len() > 2000 {
        return Err(AppError::Validation(
            "reason is required and must be at most 2000 characters".into(),
        ));
    }
    let expires_at = normalize_exception_expiry(body.expires_at.as_deref())?;
    let ts = now();
    // An active exception (no expiry, or still ahead) keeps the rule skipped. An expired row is
    // only a record of the earlier window, so recording a new exception renews that row instead
    // of forcing the reviewer to delete it first.
    let existing: Vec<RuleException> = crate::sql_as!(
        RuleException,
        "SELECT * FROM rule_exceptions WHERE model_id=? AND organization_id=? AND rule_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .bind(rule_id)
    .fetch_all(pool)
    .await?;
    if existing
        .iter()
        .any(|row| exception_is_active(row.expires_at.as_deref(), &ts))
    {
        return Err(AppError::Conflict(
            "rule exception already exists for this rule".into(),
        ));
    }
    if let Some(expired) = existing.first() {
        let id = expired.id.clone();
        crate::sql!(
            "UPDATE rule_exceptions SET reason=?, expires_at=?, created_by=?, created_at=? WHERE id=? AND organization_id=?",
        )
        .bind(reason)
        .bind(&expires_at)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
        // Drop any older duplicate rows for the same rule left from earlier renewals.
        for stale in existing.iter().skip(1) {
            crate::sql!("DELETE FROM rule_exceptions WHERE id=? AND organization_id=?")
                .bind(&stale.id)
                .bind(&ctx.organization_id)
                .execute(pool)
                .await?;
        }
        audit(
            pool,
            Some(&ctx.organization_id),
            Some(&ctx.user_id),
            "rule_exception",
            Some(&id),
            "renew",
            None,
            json!({"model_id": model_id, "rule_id": rule_id}),
        )
        .await?;
        return crate::sql_as!(
            RuleException,
            "SELECT * FROM rule_exceptions WHERE id=? AND organization_id=?",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from);
    }
    let id = new_id();
    crate::sql!(
        "INSERT INTO rule_exceptions (id, organization_id, model_id, rule_id, reason, expires_at, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(rule_id)
    .bind(reason)
    .bind(&expires_at)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "rule_exception",
        Some(&id),
        "create",
        None,
        json!({"model_id": model_id, "rule_id": rule_id}),
    )
    .await?;
    crate::sql_as!(
        RuleException,
        "SELECT * FROM rule_exceptions WHERE id=? AND organization_id=?",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Twin of the active-exception SQL: blank or missing expiry never expires; a timestamp is
/// active while it is still strictly after now.
pub(crate) fn exception_is_active(expires_at: Option<&str>, now: &str) -> bool {
    match expires_at.map(str::trim).filter(|value| !value.is_empty()) {
        None => true,
        // A date-only expiry holds through that UTC day.
        Some(expires) if expires.len() == 10 => expires >= &now[..10],
        Some(expires) => expires > now,
    }
}

/// SQL twin of [`exception_is_active`] on `rule_exceptions.expires_at`. Binds today
/// (`YYYY-MM-DD`) and then now (RFC3339).
const ACTIVE_EXCEPTION_SQL: &str = "(expires_at IS NULL OR TRIM(expires_at) = '' \
           OR (LENGTH(TRIM(expires_at)) = 10 AND TRIM(expires_at) >= ?) \
           OR (LENGTH(TRIM(expires_at)) <> 10 AND expires_at > ?))";

/// Change the reason or expiry of an existing rule exception, active or expired, without
/// deleting it first. Deleting and re-recording would leave the rule unskipped in between, and
/// a failed re-record would lose the exception.
pub async fn update_rule_exception(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchRuleException,
) -> AppResult<RuleException> {
    let current: Option<RuleException> = crate::sql_as!(
        RuleException,
        "SELECT * FROM rule_exceptions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some(current) = current else {
        return Err(AppError::NotFound("rule exception".into()));
    };
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ThreatReview).await?;
    if body.reason.is_none() && body.expires_at.is_none() {
        return Err(AppError::Validation(
            "provide reason or expires_at to update".into(),
        ));
    }
    let reason = match body.reason.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 2000 {
                return Err(AppError::Validation(
                    "reason is required and must be at most 2000 characters".into(),
                ));
            }
            trimmed.to_string()
        }
        None => current.reason.clone(),
    };
    let expires_at = match body.expires_at.as_ref() {
        Some(raw) => normalize_exception_expiry(raw.as_deref())?,
        None => current.expires_at.clone(),
    };
    let ts = now();
    // Reviving an expired row must not leave two active exceptions for the same rule.
    if exception_is_active(expires_at.as_deref(), &ts) {
        let siblings: Vec<RuleException> = crate::sql_as!(
            RuleException,
            "SELECT * FROM rule_exceptions WHERE model_id=? AND organization_id=? AND rule_id=? AND id<>?",
        )
        .bind(&current.model_id)
        .bind(&ctx.organization_id)
        .bind(&current.rule_id)
        .bind(id)
        .fetch_all(pool)
        .await?;
        if siblings
            .iter()
            .any(|row| exception_is_active(row.expires_at.as_deref(), &ts))
        {
            return Err(AppError::Conflict(
                "rule exception already exists for this rule".into(),
            ));
        }
    }
    crate::sql!(
        "UPDATE rule_exceptions SET reason=?, expires_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&reason)
    .bind(&expires_at)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "rule_exception",
        Some(id),
        "update",
        None,
        json!({"model_id": current.model_id, "rule_id": current.rule_id, "reason": reason, "expires_at": expires_at, "previous_reason": current.reason, "previous_expires_at": current.expires_at}),
    )
    .await?;
    crate::sql_as!(
        RuleException,
        "SELECT * FROM rule_exceptions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn delete_rule_exception(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let row: Option<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT model_id, rule_id FROM rule_exceptions WHERE id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((model_id, rule_id)) = row else {
        return Err(AppError::NotFound("rule exception".into()));
    };
    let _ = get_model_for(pool, ctx, &model_id, Permission::ThreatReview).await?;
    crate::sql!("DELETE FROM rule_exceptions WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "rule_exception",
        Some(id),
        "delete",
        None,
        json!({"model_id": model_id, "rule_id": rule_id}),
    )
    .await?;
    Ok(())
}

pub async fn list_references(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelReference>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(ModelReference,
        "SELECT * FROM references_table WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_reference(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateReference,
) -> AppResult<ModelReference> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let title = body.title.trim();
    if title.is_empty() || title.len() > 200 {
        return Err(AppError::Validation(
            "reference title is required and must be at most 200 characters".into(),
        ));
    }
    let url = normalize_reference_url(&body.url)?;
    let related_type = body.related_type.trim().to_ascii_lowercase();
    let related_id = body.related_id.trim();
    if related_id.is_empty() {
        return Err(AppError::Validation("related_id is required".into()));
    }
    ensure_related_on_model(
        pool,
        &ctx.organization_id,
        model_id,
        &related_type,
        related_id,
    )
    .await?;
    let existing: i64 = crate::sql_scalar!(
        "SELECT COUNT(*) FROM references_table
         WHERE model_id=? AND organization_id=? AND related_type=? AND related_id=? AND url=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .bind(&related_type)
    .bind(related_id)
    .bind(&url)
    .fetch_one(pool)
    .await?;
    if existing > 0 {
        return Err(AppError::Conflict(
            "reference already exists for this record".into(),
        ));
    }
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO references_table (id, organization_id, model_id, related_type, related_id, url, title, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&related_type)
    .bind(related_id)
    .bind(&url)
    .bind(title)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "reference",
        Some(&id),
        "create",
        None,
        json!({"model_id": model_id, "related_type": related_type, "related_id": related_id}),
    )
    .await?;
    crate::sql_as!(
        ModelReference,
        "SELECT * FROM references_table WHERE id=? AND organization_id=?",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn delete_reference(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let row: Option<(Option<String>, String, String)> = sqlx::query_as(crate::db::translate(
        "SELECT model_id, related_type, related_id FROM references_table WHERE id=? AND organization_id=?",
    ).as_ref())
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((model_id, related_type, related_id)) = row else {
        return Err(AppError::NotFound("reference".into()));
    };
    let Some(model_id) = model_id else {
        return Err(AppError::NotFound("reference".into()));
    };
    let _ = get_model_for(pool, ctx, &model_id, Permission::ModelWrite).await?;
    crate::sql!("DELETE FROM references_table WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "reference",
        Some(id),
        "delete",
        None,
        json!({"model_id": model_id, "related_type": related_type, "related_id": related_id}),
    )
    .await?;
    Ok(())
}

fn normalize_reference_url(raw: &str) -> AppResult<String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2000 || url.chars().any(char::is_whitespace) {
        return Err(AppError::Validation(
            "reference url must be an http(s) URL of at most 2000 characters".into(),
        ));
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(AppError::Validation(
            "reference url must start with http:// or https://".into(),
        ));
    }
    Ok(url.to_string())
}

pub async fn list_candidates(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ThreatCandidate>> {
    let _ = get_model(pool, ctx, model_id).await?;
    let rows: Vec<ThreatCandidate> = crate::sql_as!(ThreatCandidate,
        "SELECT * FROM threat_candidates WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let mut rows = rows;
    for row in &mut rows {
        reopen_expired_suppression(row);
    }
    Ok(rows)
}

async fn get_candidate(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<ThreatCandidate> {
    let mut candidate = crate::sql_as!(
        ThreatCandidate,
        "SELECT * FROM threat_candidates WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("candidate".into()))?;
    reopen_expired_suppression(&mut candidate);
    Ok(candidate)
}

pub async fn review_candidate(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    action: &str,
    body: ReviewAction,
) -> AppResult<ThreatCandidate> {
    let candidate = get_candidate(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &candidate.model_id, Permission::ThreatReview).await?;
    if !candidate_awaits_review(&candidate) {
        return Err(AppError::Conflict("candidate already reviewed".into()));
    }
    let ts = now();
    match action {
        "accept" => {
            // Acceptance creates a formal security conclusion and its whole downstream
            // work chain. Preload read-only inputs, then commit the conclusion atomically.
            let taxonomy_json = if candidate.taxonomy_json.trim() != "[]"
                && !candidate.taxonomy_json.trim().is_empty()
            {
                candidate.taxonomy_json.clone()
            } else {
                library_taxonomy_json(pool, &ctx.organization_id, candidate.library_id.as_deref())
                    .await?
            };
            let risk_def = v1::default_risk_def(pool, &ctx.organization_id).await?;
            let mut tx = pool.begin().await?;
            crate::sql!(
                "UPDATE threat_candidates SET status='accepted', suppression_reason=NULL, suppression_expires_at=NULL, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(&ctx.user_id)
            .bind(&ts)
            .bind(&ts)
            .bind(id)
            .bind(&ctx.organization_id)
            .execute(&mut *tx)
            .await?;
            materialize_threat(&mut tx, ctx, &candidate, taxonomy_json, risk_def).await?;
            tx.commit().await?;
        }
        "reject" => {
            if body.reason.as_deref().unwrap_or("").trim().is_empty() {
                return Err(AppError::Validation("rejection requires a reason".into()));
            }
            crate::sql!(
                "UPDATE threat_candidates SET status='rejected', suppression_reason=?, suppression_expires_at=NULL, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(&body.reason)
            .bind(&ctx.user_id)
            .bind(&ts)
            .bind(&ts)
            .bind(id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
        "suppress" => {
            if body.reason.as_deref().unwrap_or("").trim().is_empty() {
                return Err(AppError::Validation("suppression requires a reason".into()));
            }
            crate::sql!(
                "UPDATE threat_candidates SET status='suppressed', suppression_reason=?, suppression_expires_at=?, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(&body.reason)
            .bind(normalize_suppression_expiry(body.expires_at.as_deref())?)
            .bind(&ctx.user_id)
            .bind(&ts)
            .bind(&ts)
            .bind(id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
        _ => return Err(AppError::BadRequest("unknown review action".into())),
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_candidate",
        Some(id),
        action,
        None,
        json!({"reason": body.reason}),
    )
    .await?;
    let _ = record_model_revision(pool, ctx, &candidate.model_id, "candidate review").await?;
    get_candidate(pool, ctx, id).await
}

const CANDIDATE_SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

pub async fn patch_candidate(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchCandidate,
) -> AppResult<ThreatCandidate> {
    let candidate = get_candidate(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &candidate.model_id, Permission::ThreatReview).await?;
    if !candidate_awaits_review(&candidate) {
        return Err(AppError::Conflict("candidate already reviewed".into()));
    }
    let mut severity = candidate.severity.clone();
    if let Some(next) = body.severity.as_deref().map(str::trim) {
        if !CANDIDATE_SEVERITIES.contains(&next) {
            return Err(AppError::Validation(
                "severity must be info, low, medium, high, or critical".into(),
            ));
        }
        severity = next.to_string();
    }
    let assignee = match body.assignee.as_deref() {
        None => candidate.assignee.clone(),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    };
    if body.severity.is_none() && body.assignee.is_none() {
        return Err(AppError::Validation(
            "severity or assignee is required".into(),
        ));
    }
    let ts = now();
    crate::sql!(
        "UPDATE threat_candidates SET severity=?, assignee=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&severity)
    .bind(&assignee)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_candidate",
        Some(id),
        "patch",
        None,
        json!({"severity": severity, "assignee": assignee}),
    )
    .await?;
    get_candidate(pool, ctx, id).await
}

pub async fn review_candidates_bulk(
    pool: &DbPool,
    ctx: &TenantCtx,
    body: BulkReview,
) -> AppResult<Vec<ThreatCandidate>> {
    let mut ids = Vec::new();
    for id in &body.ids {
        let id = id.trim();
        if id.is_empty() {
            continue;
        }
        if !ids.iter().any(|existing| existing == id) {
            ids.push(id.to_string());
        }
    }
    if ids.is_empty() {
        return Err(AppError::Validation("ids are required".into()));
    }
    if ids.len() > 100 {
        return Err(AppError::Validation(
            "bulk review is limited to 100 candidates".into(),
        ));
    }
    let action = body.action.trim();
    if !matches!(action, "accept" | "reject" | "suppress") {
        return Err(AppError::BadRequest("unknown review action".into()));
    }
    let preview = ReviewAction {
        reason: body.reason.clone(),
        expires_at: body.expires_at.clone(),
    };
    let suppression_expiry = if action == "suppress" {
        normalize_suppression_expiry(body.expires_at.as_deref())?
    } else {
        None
    };
    let mut candidates = Vec::with_capacity(ids.len());
    for id in &ids {
        let candidate = get_candidate(pool, ctx, id).await?;
        let _ = get_model_for(pool, ctx, &candidate.model_id, Permission::ThreatReview).await?;
        if !candidate_awaits_review(&candidate) {
            return Err(AppError::Conflict("candidate already reviewed".into()));
        }
        if action == "reject" && preview.reason.as_deref().unwrap_or("").trim().is_empty() {
            return Err(AppError::Validation("rejection requires a reason".into()));
        }
        if action == "suppress" && preview.reason.as_deref().unwrap_or("").trim().is_empty() {
            return Err(AppError::Validation("suppression requires a reason".into()));
        }
        candidates.push(candidate);
    }

    // Bulk review is one analyst decision. Do not leave a batch half-reviewed if one
    // materialized threat chain cannot be created.
    let taxonomies = if action == "accept" {
        let mut values = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            values.push(
                if candidate.taxonomy_json.trim() != "[]"
                    && !candidate.taxonomy_json.trim().is_empty()
                {
                    candidate.taxonomy_json.clone()
                } else {
                    library_taxonomy_json(
                        pool,
                        &ctx.organization_id,
                        candidate.library_id.as_deref(),
                    )
                    .await?
                },
            );
        }
        values
    } else {
        Vec::new()
    };
    let risk_def = if action == "accept" {
        Some(v1::default_risk_def(pool, &ctx.organization_id).await?)
    } else {
        None
    };
    let mut tx = pool.begin().await?;
    let ts = now();
    for (index, candidate) in candidates.iter().enumerate() {
        match action {
            "accept" => {
                crate::sql!(
                    "UPDATE threat_candidates SET status='accepted', suppression_reason=NULL, suppression_expires_at=NULL, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
                )
                .bind(&ctx.user_id)
                .bind(&ts)
                .bind(&ts)
                .bind(&candidate.id)
                .bind(&ctx.organization_id)
                .execute(&mut *tx)
                .await?;
                materialize_threat(
                    &mut tx,
                    ctx,
                    candidate,
                    taxonomies[index].clone(),
                    risk_def
                        .clone()
                        .expect("acceptance preloads the risk model"),
                )
                .await?;
            }
            "reject" => {
                crate::sql!(
                    "UPDATE threat_candidates SET status='rejected', suppression_reason=?, suppression_expires_at=NULL, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
                )
                .bind(&preview.reason)
                .bind(&ctx.user_id)
                .bind(&ts)
                .bind(&ts)
                .bind(&candidate.id)
                .bind(&ctx.organization_id)
                .execute(&mut *tx)
                .await?;
            }
            "suppress" => {
                crate::sql!(
                    "UPDATE threat_candidates SET status='suppressed', suppression_reason=?, suppression_expires_at=?, reviewed_by=?, reviewed_at=?, updated_at=? WHERE id=? AND organization_id=?",
                )
                .bind(&preview.reason)
                .bind(&suppression_expiry)
                .bind(&ctx.user_id)
                .bind(&ts)
                .bind(&ts)
                .bind(&candidate.id)
                .bind(&ctx.organization_id)
                .execute(&mut *tx)
                .await?;
            }
            _ => unreachable!("action was validated before the transaction"),
        }
    }
    tx.commit().await?;

    for candidate in &candidates {
        audit(
            pool,
            Some(&ctx.organization_id),
            Some(&ctx.user_id),
            "threat_candidate",
            Some(&candidate.id),
            action,
            None,
            json!({"reason": preview.reason}),
        )
        .await?;
        let _ = record_model_revision(pool, ctx, &candidate.model_id, "candidate review").await?;
    }
    let mut updated = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        updated.push(get_candidate(pool, ctx, &candidate.id).await?);
    }
    Ok(updated)
}

async fn materialize_threat(
    connection: &mut DbConnection,
    ctx: &TenantCtx,
    candidate: &ThreatCandidate,
    taxonomy_json: String,
    risk_def: crate::engines::risk::RiskModelDef,
) -> AppResult<()> {
    let threat_id = new_id();
    let ts = now();
    let stride = candidate
        .explanation_json
        .parse::<Value>()
        .ok()
        .and_then(|v| v.get("stride").and_then(Value::as_str).map(str::to_string));
    crate::sql!(
        "INSERT INTO threats (id, organization_id, model_id, candidate_id, library_id, title, description, status, severity, stride, generated_by, confidence, affected_element_ids_json, evidence_ids_json, taxonomy_json, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 'rule_engine', ?, ?, '[]', ?, ?, ?, ?)",
    )
    .bind(&threat_id)
    .bind(&ctx.organization_id)
    .bind(&candidate.model_id)
    .bind(&candidate.id)
    .bind(&candidate.library_id)
    .bind(&candidate.title)
    .bind(candidate.evidence_json.as_str())
    .bind(&candidate.severity)
    .bind(&stride)
    .bind(candidate.confidence)
    .bind(&candidate.affected_element_ids_json)
    .bind(&taxonomy_json)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    let scenario_id = new_id();
    crate::sql!(
        "INSERT INTO threat_scenarios (id, organization_id, threat_id, title, description, actor, created_at)
         VALUES (?, ?, ?, ?, ?, 'unspecified attacker', ?)",
    )
    .bind(&scenario_id)
    .bind(&ctx.organization_id)
    .bind(&threat_id)
    .bind(format!("{} scenario", candidate.title))
    .bind("Generated from accepted candidate.")
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    let scored = risk_engine::score_from_severity(&risk_def, &candidate.severity);
    let breakdown_json = risk_breakdown_json(&scored.breakdown)?;
    let risk_id = new_id();
    crate::sql!(
        "INSERT INTO risks (id, organization_id, model_id, threat_id, scenario_id, title, status, scoring_method, calculated_breakdown_json, calculated_score, final_score, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&risk_id)
    .bind(&ctx.organization_id)
    .bind(&candidate.model_id)
    .bind(&threat_id)
    .bind(&scenario_id)
    .bind(&candidate.title)
    .bind(risk_def.method.as_str())
    .bind(&breakdown_json)
    .bind(scored.score)
    .bind(scored.score)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    let finding_id = new_id();
    crate::sql!(
        "INSERT INTO findings (id, organization_id, model_id, threat_id, risk_id, title, status, severity, source, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?, 'accepted_candidate', ?, ?)",
    )
    .bind(&finding_id)
    .bind(&ctx.organization_id)
    .bind(&candidate.model_id)
    .bind(&threat_id)
    .bind(&risk_id)
    .bind(&candidate.title)
    .bind(&candidate.severity)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    crate::sql!(
        "INSERT INTO remediation_tasks (id, organization_id, finding_id, title, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'open', ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(&finding_id)
    .bind(format!("Remediate {}", candidate.title))
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    crate::sql!(
        "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, related_type, related_id, created_by, created_at)
         VALUES (?, ?, ?, 'json', ?, ?, 'threat', ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(&candidate.model_id)
    .bind(format!("Evidence for {}", candidate.title))
    .bind(&candidate.evidence_json)
    .bind(&threat_id)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(&mut *connection)
    .await?;

    let recs: Vec<String> =
        serde_json::from_str(&candidate.recommendations_json).unwrap_or_default();
    for rec in recs {
        if let Some(control_id) = rec
            .strip_prefix("Apply control `")
            .and_then(|s| s.strip_suffix('`'))
        {
            let impl_id = new_id();
            crate::sql!(
                "INSERT INTO control_implementations (id, organization_id, model_id, control_id, threat_id, status, notes, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 'not_implemented', ?, ?, ?)",
            )
            .bind(&impl_id)
            .bind(&ctx.organization_id)
            .bind(&candidate.model_id)
            .bind(control_id)
            .bind(&threat_id)
            .bind(&rec)
            .bind(&ts)
            .bind(&ts)
            .execute(&mut *connection)
            .await?;
            crate::sql!(
                "INSERT INTO threat_controls (threat_id, control_implementation_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(&threat_id)
            .bind(&impl_id)
            .execute(&mut *connection)
            .await?;
            // Accepting a candidate used to leave only an implementation choice behind. A draft
            // requirement carries what must be true, so the threat has something testable to
            // answer and a reviewer has something to verify.
            let exists: Option<String> = crate::sql_scalar!(
                "SELECT id FROM security_requirements
                 WHERE organization_id=? AND model_id=? AND threat_id=? AND control_implementation_id=?",
            )
            .bind(&ctx.organization_id)
            .bind(&candidate.model_id)
            .bind(&threat_id)
            .bind(&impl_id)
            .fetch_optional(&mut *connection)
            .await?;
            if exists.is_none() {
                let catalog: Option<(String, Option<String>, Option<String>)> = crate::sql_as!(
                    (String, Option<String>, Option<String>),
                    "SELECT name, objective, verification_procedure FROM controls
                     WHERE control_id=? AND (organization_id IS NULL OR organization_id=?)
                     ORDER BY organization_id IS NULL
                     LIMIT 1",
                )
                .bind(control_id)
                .bind(&ctx.organization_id)
                .fetch_optional(&mut *connection)
                .await?;
                let fallback_statement = rec
                    .trim()
                    .trim_start_matches("Apply control `")
                    .trim_end_matches('`')
                    .trim()
                    .to_string();
                let catalog_name = catalog
                    .as_ref()
                    .map(|(name, _, _)| name.trim())
                    .filter(|name| !name.is_empty());
                let title = format!(
                    "{} — {}",
                    candidate.title,
                    catalog_name.unwrap_or(control_id)
                );
                let statement = catalog
                    .as_ref()
                    .and_then(|(_, objective, _)| nonempty(objective.as_deref()))
                    .unwrap_or(fallback_statement);
                let verification_procedure = catalog
                    .as_ref()
                    .and_then(|(_, _, procedure)| nonempty(procedure.as_deref()));
                let code = next_requirement_code(connection, &candidate.model_id).await?;
                crate::sql!(
                    "INSERT INTO security_requirements (id, organization_id, model_id, code, title, statement, rationale, status, priority, threat_id, control_implementation_id, element_ids_json, verification_procedure, created_by, created_at, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, 'draft', 'medium', ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(new_id())
                .bind(&ctx.organization_id)
                .bind(&candidate.model_id)
                .bind(&code)
                .bind(&title)
                .bind(&statement)
                .bind(format!("Accepted candidate from rule {}", candidate.rule_id))
                .bind(&threat_id)
                .bind(&impl_id)
                .bind(&candidate.affected_element_ids_json)
                .bind(&verification_procedure)
                .bind(&ctx.user_id)
                .bind(&ts)
                .bind(&ts)
                .execute(&mut *connection)
                .await?;
            }
        }
    }
    Ok(())
}

pub async fn list_threats(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<Threat>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

/// Create a formal Threat. With `library_id` this instantiates a library item and the full
/// down-stream chain the library promises; without it the analyst is recording a threat they
/// identified themselves, so only the threat is created — inventing a risk, finding, or
/// remediation for a hand-written threat would assert a treatment nobody decided on.
pub async fn create_threat(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateThreat,
) -> AppResult<Threat> {
    let model = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let library_id = body
        .library_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    match library_id {
        Some(library_id) => {
            instantiate_library_threat(pool, ctx, model_id, &model, &library_id, body).await
        }
        None => create_manual_threat(pool, ctx, model_id, body).await,
    }
}

/// A hand-authored threat: `title` is required, taxonomy is validated against the catalog, and
/// affected elements must already exist on this model.
async fn create_manual_threat(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateThreat,
) -> AppResult<Threat> {
    let title = body.title.as_deref().map(str::trim).unwrap_or("");
    if title.is_empty() {
        return Err(AppError::Validation(
            "title is required when no library_id is given".into(),
        ));
    }
    let severity = body
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "medium".into());
    if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
        return Err(AppError::Validation(
            "severity must be low, medium, high, or critical".into(),
        ));
    }
    if let Some(confidence) = body.confidence {
        if !(0.0..=1.0).contains(&confidence) {
            return Err(AppError::Validation(
                "confidence must be between 0 and 1".into(),
            ));
        }
    }
    let mappings = body.taxonomy.unwrap_or_default();
    validate_taxonomy_mappings(pool, &ctx.organization_id, &mappings).await?;
    let taxonomy_json = serde_json::to_string(&mappings)?;
    let affected =
        validate_affected_elements(pool, ctx, model_id, body.affected_element_ids).await?;
    let affected_json = serde_json::to_string(&affected)?;
    let description = body
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let stride = body
        .stride
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let threat_id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO threats (id, organization_id, model_id, candidate_id, library_id, title, description, status, severity, stride, generated_by, confidence, affected_element_ids_json, evidence_ids_json, taxonomy_json, created_by, created_at, updated_at)
         VALUES (?, ?, ?, NULL, NULL, ?, ?, 'open', ?, ?, 'manual', ?, ?, '[]', ?, ?, ?, ?)",
    )
    .bind(&threat_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(title)
    .bind(description)
    .bind(&severity)
    .bind(stride)
    .bind(body.confidence)
    .bind(&affected_json)
    .bind(&taxonomy_json)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat",
        Some(&threat_id),
        "create_manual",
        None,
        json!({"model_id": model_id, "title": title, "severity": severity}),
    )
    .await?;
    crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(&threat_id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Every affected element must already exist on this model; duplicates and blanks are dropped
/// rather than rejected so a caller can resend a selection.
async fn validate_affected_elements(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    element_ids: Option<Vec<String>>,
) -> AppResult<Vec<String>> {
    let mut affected = Vec::new();
    if let Some(element_ids) = element_ids {
        for element_id in element_ids {
            let trimmed = element_id.trim();
            if trimmed.is_empty() || affected.iter().any(|id: &String| id == trimmed) {
                continue;
            }
            let exists: Option<String> = crate::sql_scalar!(
                "SELECT id FROM architecture_elements WHERE id=? AND model_id=? AND organization_id=?",
            )
            .bind(trimmed)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
            if exists.is_none() {
                return Err(AppError::Validation(format!(
                    "element `{trimmed}` is not on this threat model architecture"
                )));
            }
            affected.push(trimmed.to_string());
        }
    }
    Ok(affected)
}

async fn instantiate_library_threat(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    model: &ThreatModel,
    library_id: &str,
    body: CreateThreat,
) -> AppResult<Threat> {
    type LibraryItemRow = (
        String,
        String,
        Option<String>,
        String,
        Option<String>,
        String,
    );
    let item: Option<LibraryItemRow> = sqlx::query_as(crate::db::translate(
        "SELECT library_id, name, description, severity, stride, taxonomy_json FROM threat_library_items
         WHERE library_id=?
           AND (
             organization_id IS NULL
             OR (organization_id=? AND project_id IS NULL)
             OR (organization_id=? AND project_id=?)
           )
         ORDER BY CASE
           WHEN project_id = ? THEN 0
           WHEN organization_id IS NOT NULL AND project_id IS NULL THEN 1
           ELSE 2
         END
         LIMIT 1",
    ).as_ref())
    .bind(library_id)
    .bind(&ctx.organization_id)
    .bind(&ctx.organization_id)
    .bind(&model.project_id)
    .bind(&model.project_id)
    .fetch_optional(pool)
    .await?;
    let Some((library_id, name, description, severity, stride, taxonomy_json)) = item else {
        return Err(AppError::NotFound("threat library item".into()));
    };
    let mappings: Vec<crate::domain::TaxonomyMapping> =
        serde_json::from_str(&taxonomy_json).unwrap_or_default();
    validate_taxonomy_mappings(pool, &ctx.organization_id, &mappings).await?;
    let taxonomy_json = serde_json::to_string(&mappings)?;

    let affected =
        validate_affected_elements(pool, ctx, model_id, body.affected_element_ids).await?;

    let threat_id = new_id();
    let ts = now();
    let affected_json = serde_json::to_string(&affected)?;
    // A library threat promises the same formal downstream chain as candidate acceptance.
    // Commit the threat, scenario, risk, finding, remediation, and evidence together.
    let risk_def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    let mut tx = pool.begin().await?;
    let evidence_body = json!({
        "text": format!("Instantiated from threat library `{library_id}`."),
        "library_id": library_id,
    })
    .to_string();
    crate::sql!(
        "INSERT INTO threats (id, organization_id, model_id, candidate_id, library_id, title, description, status, severity, stride, generated_by, confidence, affected_element_ids_json, evidence_ids_json, taxonomy_json, created_by, created_at, updated_at)
         VALUES (?, ?, ?, NULL, ?, ?, ?, 'open', ?, ?, 'library', NULL, ?, '[]', ?, ?, ?, ?)",
    )
    .bind(&threat_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&library_id)
    .bind(&name)
    .bind(&description)
    .bind(&severity)
    .bind(&stride)
    .bind(&affected_json)
    .bind(&taxonomy_json)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    let scenario_id = new_id();
    crate::sql!(
        "INSERT INTO threat_scenarios (id, organization_id, threat_id, title, description, actor, created_at)
         VALUES (?, ?, ?, ?, ?, 'unspecified attacker', ?)",
    )
    .bind(&scenario_id)
    .bind(&ctx.organization_id)
    .bind(&threat_id)
    .bind(format!("{name} scenario"))
    .bind(
        description
            .clone()
            .unwrap_or_else(|| "Generated from threat library.".into()),
    )
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    let scored = risk_engine::score_from_severity(&risk_def, &severity);
    let breakdown_json = risk_breakdown_json(&scored.breakdown)?;
    let risk_id = new_id();
    crate::sql!(
        "INSERT INTO risks (id, organization_id, model_id, threat_id, scenario_id, title, status, scoring_method, calculated_breakdown_json, calculated_score, final_score, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&risk_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&threat_id)
    .bind(&scenario_id)
    .bind(&name)
    .bind(risk_def.method.as_str())
    .bind(&breakdown_json)
    .bind(scored.score)
    .bind(scored.score)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    let finding_id = new_id();
    crate::sql!(
        "INSERT INTO findings (id, organization_id, model_id, threat_id, risk_id, title, status, severity, source, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?, 'threat_library', ?, ?)",
    )
    .bind(&finding_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&threat_id)
    .bind(&risk_id)
    .bind(&name)
    .bind(&severity)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    crate::sql!(
        "INSERT INTO remediation_tasks (id, organization_id, finding_id, title, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'open', ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(&finding_id)
    .bind(format!("Remediate {name}"))
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    crate::sql!(
        "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, related_type, related_id, created_by, created_at)
         VALUES (?, ?, ?, 'json', ?, ?, 'threat', ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(format!("Evidence for {name}"))
    .bind(&evidence_body)
    .bind(&threat_id)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat",
        Some(&threat_id),
        "create_from_library",
        None,
        json!({"library_id": library_id, "model_id": model_id}),
    )
    .await?;

    crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(&threat_id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_threat(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchThreat,
) -> AppResult<Threat> {
    if body.status.is_none() && body.taxonomy.is_none() && body.affected_element_ids.is_none() {
        return Err(AppError::Validation(
            "provide status, taxonomy, and/or affected_element_ids to update".into(),
        ));
    }
    let current = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("threat".into()))?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;

    let status = if let Some(raw) = body.status.as_ref() {
        let status = raw.trim().to_ascii_lowercase();
        match status.as_str() {
            "open" | "in_progress" | "mitigated" | "accepted" | "closed" => status,
            _ => {
                return Err(AppError::Validation(
                    "threat status must be open, in_progress, mitigated, accepted, or closed"
                        .into(),
                ))
            }
        }
    } else {
        current.status.clone()
    };

    let taxonomy_json = if let Some(mappings) = body.taxonomy.as_ref() {
        validate_taxonomy_mappings(pool, &ctx.organization_id, mappings).await?;
        serde_json::to_string(mappings)?
    } else {
        current.taxonomy_json.clone()
    };

    // Links are validated against the threat's own model before anything is written, so a
    // foreign or unknown element refuses the whole patch.
    let affected_json = if body.affected_element_ids.is_some() {
        let affected = validate_affected_elements(
            pool,
            ctx,
            &current.model_id,
            body.affected_element_ids.clone(),
        )
        .await?;
        serde_json::to_string(&affected)?
    } else {
        current.affected_element_ids_json.clone()
    };

    let ts = now();
    crate::sql!(
        "UPDATE threats SET status=?, taxonomy_json=?, affected_element_ids_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&status)
    .bind(&taxonomy_json)
    .bind(&affected_json)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn validate_taxonomy_mappings(
    pool: &DbPool,
    organization_id: &str,
    mappings: &[crate::domain::TaxonomyMapping],
) -> AppResult<()> {
    for mapping in mappings {
        let scheme = mapping.scheme.trim();
        let key = mapping.key.trim();
        if scheme.is_empty() || key.is_empty() {
            return Err(AppError::Validation(
                "taxonomy mapping requires scheme and key".into(),
            ));
        }
        let exists: Option<String> = crate::sql_scalar!(
            "SELECT id FROM taxonomy_items
             WHERE scheme=? AND key=? AND (organization_id IS NULL OR organization_id=?)",
        )
        .bind(scheme)
        .bind(key)
        .bind(organization_id)
        .fetch_optional(pool)
        .await?;
        if exists.is_none() {
            return Err(AppError::Validation(format!(
                "invalid taxonomy reference {scheme}/{key}"
            )));
        }
    }
    Ok(())
}

async fn library_taxonomy_json(
    pool: &DbPool,
    organization_id: &str,
    library_id: Option<&str>,
) -> AppResult<String> {
    let Some(library_id) = library_id.filter(|id| !id.is_empty()) else {
        return Ok("[]".into());
    };
    let raw: Option<String> = crate::sql_scalar!(
        "SELECT taxonomy_json FROM threat_library_items
         WHERE library_id=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(library_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(raw.unwrap_or_else(|| "[]".into()))
}

pub async fn list_scenarios(
    pool: &DbPool,
    ctx: &TenantCtx,
    threat_id: &str,
) -> AppResult<Vec<ThreatScenario>> {
    Ok(crate::sql_as!(ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id WHERE s.threat_id=? AND t.organization_id=?",
    )
    .bind(threat_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_scenarios_for_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ThreatScenario>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id
         WHERE t.model_id=? AND t.organization_id=? ORDER BY s.created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_scenario(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateScenario,
) -> AppResult<ThreatScenario> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let title = body.title.trim();
    if title.is_empty() {
        return Err(AppError::Validation("scenario title is required".into()));
    }
    let threat_id = body.threat_id.trim();
    if threat_id.is_empty() {
        return Err(AppError::Validation("threat_id is required".into()));
    }
    let exists: Option<String> = crate::sql_scalar!(
        "SELECT id FROM threats WHERE id=? AND model_id=? AND organization_id=?",
    )
    .bind(threat_id)
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    if exists.is_none() {
        return Err(AppError::Validation(
            "threat is not on this threat model".into(),
        ));
    }
    let description = body
        .description
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let actor = body
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO threat_scenarios (id, organization_id, threat_id, title, description, actor, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(threat_id)
    .bind(title)
    .bind(&description)
    .bind(&actor)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_scenario",
        Some(&id),
        "create",
        None,
        json!({"model_id": model_id, "threat_id": threat_id}),
    )
    .await?;
    crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id
         WHERE s.id=? AND t.organization_id=?",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_scenario(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchScenario,
) -> AppResult<ThreatScenario> {
    let current = crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id
         WHERE s.id=? AND t.organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("scenario".into()))?;

    let threat = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(&current.threat_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("threat".into()))?;
    let _ = get_model_for(pool, ctx, &threat.model_id, Permission::ModelWrite).await?;

    let title = match body.title {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(AppError::Validation("scenario title is required".into()));
            }
            trimmed.to_string()
        }
        None => current.title,
    };
    let description = match body.description {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value.trim().to_string()),
        None => current.description,
    };
    let actor = match body.actor {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value.trim().to_string()),
        None => current.actor,
    };

    crate::sql!(
        "UPDATE threat_scenarios SET title=?, description=?, actor=? WHERE id=? AND organization_id=?",
    )
    .bind(&title)
    .bind(&description)
    .bind(&actor)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;

    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_scenario",
        Some(id),
        "update",
        None,
        json!({"title": title}),
    )
    .await?;

    crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id
         WHERE s.id=? AND t.organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Risk treatment coverage for a model: what each risk claims to do, and whether a control actually
/// sits behind that claim.
///
/// The documented flow runs `Risk -> Treatment -> Control -> Verification`, but a treatment records
/// only a strategy and notes, and a control implementation links to a *threat*. Nothing joins them
/// directly, so "what mitigates this risk?" and "is that mitigation implemented?" had no answer.
/// The relationship is derived through the threat the risk came from rather than stored twice.
pub async fn treatment_coverage(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<TreatmentCoverage> {
    let _ = get_model(pool, ctx, model_id).await?;

    type Row = (
        String,
        String,
        String,
        i64,
        Option<String>,
        Option<String>,
        i64,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT r.id, r.title, r.status, r.final_score, r.threat_id,
                (SELECT t.strategy FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1) AS strategy,
                (SELECT COUNT(*) FROM control_implementations ci
                  WHERE ci.organization_id = r.organization_id AND ci.model_id = r.model_id
                    AND (ci.threat_id = r.threat_id
                         OR EXISTS (SELECT 1 FROM threat_controls tc
                                     WHERE tc.threat_id = r.threat_id
                                       AND tc.control_implementation_id = ci.id))) AS mitigating,
                (SELECT COUNT(*) FROM control_implementations ci
                  WHERE ci.organization_id = r.organization_id AND ci.model_id = r.model_id
                    AND ci.status = 'verified'
                    AND (ci.threat_id = r.threat_id
                         OR EXISTS (SELECT 1 FROM threat_controls tc
                                     WHERE tc.threat_id = r.threat_id
                                       AND tc.control_implementation_id = ci.id))) AS verified
         FROM risks r
         WHERE r.organization_id = ? AND r.model_id = ?
         ORDER BY r.final_score DESC, r.created_at DESC",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;

    let mut summary = TreatmentCoverageSummary {
        risks: rows.len() as i64,
        untreated: 0,
        unsupported_mitigation: 0,
        with_verified_control: 0,
    };
    let mut risks = Vec::with_capacity(rows.len());
    for (risk_id, title, status, final_score, threat_id, strategy, mitigating, verified) in rows {
        if strategy.is_none() {
            summary.untreated += 1;
        }
        if verified > 0 {
            summary.with_verified_control += 1;
        }
        // Only `mitigate` claims that a control is doing the work: accept, avoid, transfer and
        // reject are decisions that do not depend on one.
        let unsupported_mitigation = strategy.as_deref() == Some("mitigate") && mitigating == 0;
        if unsupported_mitigation {
            summary.unsupported_mitigation += 1;
        }
        risks.push(RiskTreatmentCoverage {
            risk_id,
            title,
            status,
            final_score,
            threat_id,
            strategy,
            mitigating_controls: mitigating,
            verified_controls: verified,
            unsupported_mitigation,
        });
    }
    Ok(TreatmentCoverage { risks, summary })
}

pub async fn list_risks(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<RiskView>> {
    let _ = get_model(pool, ctx, model_id).await?;
    let risks = crate::sql_as!(
        Risk,
        "SELECT * FROM risks WHERE model_id=? AND organization_id=? ORDER BY final_score DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    // The review date in force is the one on the latest treatment, the same row the release gate
    // reads, so the model Risks tab can mark an expired acceptance the way the Risks queue does.
    let review_dates: Vec<(String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT r.id,
                (SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1)
         FROM risks r
         WHERE r.model_id = ? AND r.organization_id = ?",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let review_dates: std::collections::HashMap<String, Option<String>> =
        review_dates.into_iter().collect();
    Ok(risk_views(risks, &def)
        .into_iter()
        .map(|mut view| {
            view.accept_expires_at = review_dates.get(&view.risk.id).cloned().flatten();
            view
        })
        .collect())
}

/// Attaches each risk's band from the active model. The level is never stored, so changing the
/// organization's default risk model re-labels every risk rather than leaving stale bands.
fn risk_views(risks: Vec<Risk>, def: &risk_engine::RiskModelDef) -> Vec<RiskView> {
    risks
        .into_iter()
        .map(|risk| risk_view_of(risk, def))
        .collect()
}

/// The one place a risk becomes a payload: the band comes from the active model's ladder and the
/// breakdown from the stored row, so every read path (list, single, gate, coverage) agrees.
///
/// The breakdown is tagged with the method that produced it. A stored breakdown that cannot be
/// parsed falls back to the risk's own method with its stored score, so a damaged row reads as a
/// label rather than failing the whole list.
fn risk_view_of(risk: Risk, def: &risk_engine::RiskModelDef) -> RiskView {
    let level = risk_engine::risk_level(def, risk.final_score);
    let stored = risk
        .override_breakdown_json
        .as_deref()
        .and_then(parse_risk_breakdown)
        .or_else(|| parse_risk_breakdown(&risk.calculated_breakdown_json));
    let method = stored
        .as_ref()
        .map(risk_engine::RiskBreakdown::method)
        .unwrap_or_else(|| risk_engine::RiskMethod::from_key(&risk.scoring_method));
    let breakdown = stored.unwrap_or_else(|| fallback_breakdown(method, risk.final_score));
    RiskView::new(risk, level, method, breakdown)
}

/// The breakdown a stored risk shows when its own JSON cannot be read. It carries no invented
/// metric values: only the method and the score the row already states.
fn fallback_breakdown(method: risk_engine::RiskMethod, score: i64) -> risk_engine::RiskBreakdown {
    match method {
        risk_engine::RiskMethod::Dread => risk_engine::RiskBreakdown::Dread {
            factors: risk_engine::DREAD_FACTORS
                .iter()
                .map(|factor| risk_engine::RiskFactor {
                    factor: (*factor).to_string(),
                    value: risk_engine::DREAD_FACTOR_MIN,
                })
                .collect(),
        },
        risk_engine::RiskMethod::Matrix => risk_engine::RiskBreakdown::Matrix {
            likelihood: score,
            impact: 1,
        },
        risk_engine::RiskMethod::Cvss31 => {
            risk_engine::RiskBreakdown::Cvss31(Box::new(risk_engine::Cvss31Metrics {
                attack_vector: "network".into(),
                attack_complexity: "high".into(),
                privileges_required: "high".into(),
                user_interaction: "required".into(),
                scope: "unchanged".into(),
                confidentiality: "none".into(),
                integrity: "none".into(),
                availability: "none".into(),
            }))
        }
    }
}

fn parse_risk_breakdown(json: &str) -> Option<risk_engine::RiskBreakdown> {
    serde_json::from_str(json).ok()
}

fn risk_breakdown_json(breakdown: &risk_engine::RiskBreakdown) -> AppResult<String> {
    Ok(serde_json::to_string(breakdown)?)
}

/// Scores a submitted breakdown against the active model. The engine owns the arithmetic and the
/// validation; this is only the error mapping.
fn score_risk_breakdown(
    def: &risk_engine::RiskModelDef,
    submitted: &risk_engine::RiskBreakdown,
) -> AppResult<risk_engine::ScoredRisk> {
    risk_engine::score(def, submitted).map_err(AppError::Validation)
}

async fn risk_view(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<RiskView> {
    let risk = get_risk(pool, ctx, id).await?;
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    let mut view = risk_view_of(risk, &def);
    view.accept_expires_at = crate::sql_scalar!(
        Option<String>,
        "SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
         WHERE t.organization_id = ? AND t.risk_id = ?
         ORDER BY t.created_at DESC, t.id DESC LIMIT 1",
    )
    .bind(&ctx.organization_id)
    .bind(id)
    .fetch_optional(pool)
    .await?
    .flatten();
    Ok(view)
}

/// The release policy in force for a model: the one stored on it, or the platform defaults when it
/// stores none. A stored policy that cannot be read falls back to the defaults rather than to
/// something stricter or looser that nobody chose.
pub async fn model_gate_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<gate_engine::GatePolicy> {
    let raw: Option<String> = crate::sql_scalar!(
        "SELECT gate_policy_json FROM threat_models WHERE id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .flatten();
    Ok(raw
        .as_deref()
        .and_then(|json| serde_json::from_str::<gate_engine::GatePolicy>(json).ok())
        .unwrap_or_default())
}

/// What a model's release policy is, and whether it is the model's own or the platform default.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ModelGatePolicy {
    pub policy: gate_engine::GatePolicy,
    /// Whether the model stores a policy. `false` means the platform defaults are in force, which
    /// is a different statement from "a policy that happens to equal the defaults".
    pub is_custom: bool,
    pub updated_at: Option<String>,
}

pub async fn get_gate_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<ModelGatePolicy> {
    let _ = get_model(pool, ctx, model_id).await?;
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(crate::db::translate(
        "SELECT gate_policy_json, gate_policy_updated_at FROM threat_models WHERE id=? AND organization_id=?",
    ).as_ref())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let (raw, updated_at) = row.unwrap_or((None, None));
    let stored = raw.as_deref().and_then(|json| {
        serde_json::from_str::<gate_engine::GatePolicy>(json)
            .ok()
            .map(|policy| (policy, json))
    });
    Ok(ModelGatePolicy {
        policy: stored
            .as_ref()
            .map(|(policy, _)| policy.clone())
            .unwrap_or_default(),
        is_custom: stored.is_some(),
        updated_at,
    })
}

/// Sets or clears a model's release policy. A policy naming a severity the platform does not have
/// is refused here, so a typo cannot be stored and then silently pass every release.
pub async fn put_gate_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    policy: Option<&gate_engine::GatePolicy>,
) -> AppResult<ModelGatePolicy> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    if let Some(policy) = policy {
        policy.validate().map_err(AppError::Validation)?;
    }
    let ts = now();
    match policy {
        Some(policy) => {
            crate::sql!(
                "UPDATE threat_models SET gate_policy_json=?, gate_policy_updated_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(serde_json::to_string(policy)?)
            .bind(&ts)
            .bind(&ts)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
        None => {
            crate::sql!(
                "UPDATE threat_models SET gate_policy_json=NULL, gate_policy_updated_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(&ts)
            .bind(&ts)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "gate_policy",
        None,
        match policy {
            Some(policy) => json!({
                "cleared": false,
                "fail_on_level": policy.fail_on_level,
                "fail_on_finding_severity": policy.fail_on_finding_severity,
                "fail_on_risk_score": policy.fail_on_risk_score,
                "require_controls_verified": policy.require_controls_verified,
                "fail_on_expired_acceptance": policy.fail_on_expired_acceptance,
            }),
            None => json!({"cleared": true}),
        },
    )
    .await?;
    get_gate_policy(pool, ctx, model_id).await
}

/// The one policy evaluation the gate endpoint and the publish transition share. Loading is
/// separate from the decision so the engine stays pure and testable (`engines::gate::evaluate`).
async fn gate_decision(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    policy: &gate_engine::GatePolicy,
) -> AppResult<gate_engine::GateDecision> {
    policy.validate().map_err(AppError::Validation)?;
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    type Row = (String, String, String, i64, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT r.id, r.title, r.status, r.final_score,
                (SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1) AS accept_expires_at
         FROM risks r
         WHERE r.organization_id = ? AND r.model_id = ?",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    let risks: Vec<gate_engine::GateRisk> = rows
        .into_iter()
        .map(
            |(id, title, status, final_score, accept_expires_at)| gate_engine::GateRisk {
                level: risk_engine::risk_level(&def, final_score),
                id,
                title,
                status,
                final_score,
                accept_expires_at,
            },
        )
        .collect();
    let findings: Vec<gate_engine::GateFinding> = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|finding| gate_engine::GateFinding {
        id: finding.id,
        title: finding.title,
        status: finding.status,
        severity: finding.severity,
    })
    .collect();
    let controls: Vec<gate_engine::GateControl> = crate::sql_as!(ControlImplementation,
        "SELECT * FROM control_implementations WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|control| gate_engine::GateControl {
        id: control.id,
        control_id: control.control_id,
        status: control.status,
    })
    .collect();
    // Candidates still waiting for review are unfinished review work. The Review tab, the
    // Candidates queue, and dashboard open_candidates already count them, so the release
    // decision reads the same rows (an expired suppression is pending review again).
    let candidates: Vec<gate_engine::GateCandidate> = list_candidates(pool, ctx, model_id)
        .await?
        .into_iter()
        .map(|candidate| gate_engine::GateCandidate {
            id: candidate.id,
            title: candidate.title,
            status: candidate.status,
            severity: candidate.severity,
            suppression_expires_at: candidate.suppression_expires_at,
        })
        .collect();
    let gate_now = now();
    Ok(gate_engine::evaluate_with_candidates(
        policy,
        &risks,
        &findings,
        &controls,
        &candidates,
        &gate_now[..10],
        &gate_now,
    ))
}

/// `may this release ship?` as a structured answer rather than report prose.
/// Answers the model's release question. A caller's policy overrides the model's for that one
/// question; without one, the model's stored policy is what is judged, and a model that stores none
/// is judged by the platform defaults.
pub async fn release_gate(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    policy: Option<gate_engine::GatePolicy>,
) -> AppResult<gate_engine::GateDecision> {
    let _ = get_model(pool, ctx, model_id).await?;
    let policy = match policy {
        Some(policy) => policy,
        None => model_gate_policy(pool, ctx, model_id).await?,
    };
    gate_decision(pool, ctx, model_id, &policy).await
}

/// What the active model makes of a submitted breakdown, without recording a risk.
///
/// The arithmetic belongs to the engine, so an interface that wants to show a score before saving
/// asks for it here instead of re-implementing CVSS or the ladders. This is a read: it writes
/// nothing, audits nothing, and changes no record.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RiskScorePreview {
    /// The method the active model scores with, which the breakdown had to match.
    pub scoring_method: risk_engine::RiskMethod,
    /// The total in the method's own units (a CVSS total is tenths of the base score).
    pub score: i64,
    /// The band that total reads as under the active model's ladder.
    pub level: String,
    /// The canonical vector string, for a CVSS breakdown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    /// The breakdown as the engine read it, so a caller can show what its input parsed to.
    pub breakdown: risk_engine::RiskBreakdown,
}

pub async fn preview_risk_score(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    submitted: &risk_engine::RiskBreakdown,
) -> AppResult<RiskScorePreview> {
    // Reading a score is reading a model, so the same permission the risk list needs is enough.
    let _ = get_model(pool, ctx, model_id).await?;
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    let scored = score_risk_breakdown(&def, submitted)?;
    Ok(RiskScorePreview {
        scoring_method: scored.breakdown.method(),
        score: scored.score,
        level: risk_engine::risk_level(&def, scored.score),
        vector: scored.vector,
        breakdown: scored.breakdown,
    })
}

// --- Security requirements -------------------------------------------------------------
//
// The link between a threat and the control that answers it. The statement is the artefact a
// developer builds to and a reviewer tests; the threat and control links keep the chain
// `Threat -> Requirement -> Control -> Verification` traceable in the export and the coverage
// projection.

pub async fn list_security_requirements(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<SecurityRequirement>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        SecurityRequirement,
        "SELECT * FROM security_requirements WHERE model_id=? AND organization_id=? ORDER BY code",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

async fn get_security_requirement(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<SecurityRequirement> {
    crate::sql_as!(
        SecurityRequirement,
        "SELECT * FROM security_requirements WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("security requirement".into()))
}

/// Continuation of the model's `SR-###` series. Taken inside the insert's transaction so two
/// requirements created at once cannot share a code.
async fn next_requirement_code(conn: &mut DbConnection, model_id: &str) -> AppResult<String> {
    let highest: Option<String> = crate::sql_scalar!(
        "SELECT code FROM security_requirements WHERE model_id=? ORDER BY code DESC LIMIT 1",
    )
    .bind(model_id)
    .fetch_optional(&mut *conn)
    .await?;
    let next = highest
        .as_deref()
        .and_then(|code| code.strip_prefix("SR-"))
        .and_then(|digits| digits.parse::<i64>().ok())
        .unwrap_or(0)
        + 1;
    Ok(format!("SR-{next:03}"))
}

/// Validates the threat / control / element links a requirement may name against this model.
async fn check_requirement_links(
    conn: &mut DbConnection,
    organization_id: &str,
    model_id: &str,
    threat_id: Option<&str>,
    control_implementation_id: Option<&str>,
    element_ids_json: &str,
) -> AppResult<()> {
    if let Some(threat_id) = threat_id {
        let found: Option<String> = crate::sql_scalar!(
            "SELECT id FROM threats WHERE id=? AND organization_id=? AND model_id=?",
        )
        .bind(threat_id)
        .bind(organization_id)
        .bind(model_id)
        .fetch_optional(&mut *conn)
        .await?;
        if found.is_none() {
            return Err(AppError::Validation(
                "threat is not on this threat model".into(),
            ));
        }
    }
    if let Some(control_id) = control_implementation_id {
        let found: Option<String> = crate::sql_scalar!(
            "SELECT id FROM control_implementations WHERE id=? AND organization_id=? AND model_id=?",
        )
        .bind(control_id)
        .bind(organization_id)
        .bind(model_id)
        .fetch_optional(&mut *conn)
        .await?;
        if found.is_none() {
            return Err(AppError::Validation(
                "control implementation is not on this threat model".into(),
            ));
        }
    }
    let element_ids: Vec<String> = serde_json::from_str(element_ids_json).unwrap_or_default();
    for element_id in element_ids {
        let found: Option<String> = crate::sql_scalar!(
            "SELECT id FROM architecture_elements WHERE id=? AND organization_id=? AND model_id=?",
        )
        .bind(&element_id)
        .bind(organization_id)
        .bind(model_id)
        .fetch_optional(&mut *conn)
        .await?;
        if found.is_none() {
            return Err(AppError::Validation(format!(
                "element `{element_id}` is not on this threat model architecture"
            )));
        }
    }
    Ok(())
}

pub async fn create_security_requirement(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateSecurityRequirement,
) -> AppResult<SecurityRequirement> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let title = body.title.trim();
    if title.is_empty() {
        return Err(AppError::Validation("requirement title is required".into()));
    }
    let statement = body.statement.trim();
    if statement.is_empty() {
        return Err(AppError::Validation(
            "requirement statement is required".into(),
        ));
    }
    let priority = body
        .priority
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "medium".into());
    if !crate::domain::REQUIREMENT_PRIORITIES.contains(&priority.as_str()) {
        return Err(AppError::Validation(
            "requirement priority must be low, medium, high, or critical".into(),
        ));
    }
    let threat_id = nonempty(body.threat_id.as_deref());
    let control_implementation_id = nonempty(body.control_implementation_id.as_deref());
    let element_ids_json = serde_json::to_string(&dedupe_ids(body.element_ids))?;
    let id = new_id();
    let ts = now();
    let mut tx = pool.begin().await?;
    check_requirement_links(
        &mut tx,
        &ctx.organization_id,
        model_id,
        threat_id.as_deref(),
        control_implementation_id.as_deref(),
        &element_ids_json,
    )
    .await?;
    let code = match nonempty(body.code.as_deref()) {
        Some(code) => code,
        None => next_requirement_code(&mut tx, model_id).await?,
    };
    crate::sql!(
        "INSERT INTO security_requirements (id, organization_id, model_id, code, title, statement, rationale, status, priority, threat_id, control_implementation_id, element_ids_json, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&code)
    .bind(title)
    .bind(statement)
    .bind(nonempty(body.rationale.as_deref()))
    .bind(&priority)
    .bind(&threat_id)
    .bind(&control_implementation_id)
    .bind(&element_ids_json)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "requirement",
        Some(&id),
        "create",
        None,
        json!({"model_id": model_id, "code": code, "threat_id": threat_id}),
    )
    .await?;
    get_security_requirement(pool, ctx, &id).await
}

pub async fn patch_security_requirement(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchSecurityRequirement,
) -> AppResult<SecurityRequirement> {
    let current = get_security_requirement(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;
    let fields = requirement_patch(body, &current)?;
    let ts = now();
    let mut tx = pool.begin().await?;
    check_requirement_links(
        &mut tx,
        &ctx.organization_id,
        &current.model_id,
        fields.threat_id.as_deref(),
        fields.control_implementation_id.as_deref(),
        &fields.element_ids_json,
    )
    .await?;
    crate::sql!(
        "UPDATE security_requirements SET title=?, statement=?, rationale=?, status=?, priority=?, threat_id=?, control_implementation_id=?, element_ids_json=?, verification_method=?, verification_procedure=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&fields.title)
    .bind(&fields.statement)
    .bind(&fields.rationale)
    .bind(&fields.status)
    .bind(&fields.priority)
    .bind(&fields.threat_id)
    .bind(&fields.control_implementation_id)
    .bind(&fields.element_ids_json)
    .bind(&fields.verification_method)
    .bind(&fields.verification_procedure)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "requirement",
        Some(id),
        "update",
        None,
        json!({"status": fields.status, "priority": fields.priority}),
    )
    .await?;
    get_security_requirement(pool, ctx, id).await
}

pub async fn delete_security_requirement(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<()> {
    let requirement = get_security_requirement(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &requirement.model_id, Permission::ModelWrite).await?;
    crate::sql!("DELETE FROM security_requirements WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "requirement",
        Some(id),
        "delete",
        None,
        json!({"model_id": requirement.model_id, "code": requirement.code}),
    )
    .await?;
    Ok(())
}

/// Records how a requirement was verified. `pass` moves it to `verified`, and a `pass` needs
/// evidence linked to the requirement first -- the same rule `verify_control` applies to a
/// control, so a claim of verification always has something behind it.
pub async fn verify_security_requirement(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: VerifySecurityRequirement,
) -> AppResult<SecurityRequirement> {
    let requirement = get_security_requirement(pool, ctx, id).await?;
    let _ = get_model_for(
        pool,
        ctx,
        &requirement.model_id,
        Permission::RequirementVerify,
    )
    .await?;
    let result = body.result.trim().to_ascii_lowercase();
    let status = match result.as_str() {
        "pass" => "verified",
        "partial" | "partially_implemented" => "implemented",
        "fail" | "failed" => "draft",
        _ => {
            return Err(AppError::Validation(
                "verification result must be pass, partial, or fail".into(),
            ))
        }
    };
    let method = nonempty(body.method.as_deref())
        .map(|value| value.to_ascii_lowercase())
        .or_else(|| requirement.verification_method.clone());
    if let Some(method) = method.as_deref() {
        if !crate::domain::REQUIREMENT_VERIFICATION_METHODS.contains(&method) {
            return Err(AppError::Validation(format!(
                "verification method must be one of {}",
                crate::domain::REQUIREMENT_VERIFICATION_METHODS.join(", ")
            )));
        }
    }
    if result == "pass" {
        let linked: i64 = crate::sql_scalar!(
            "SELECT COUNT(*) FROM evidence
             WHERE organization_id=? AND related_type='requirement' AND related_id=?",
        )
        .bind(&ctx.organization_id)
        .bind(id)
        .fetch_one(pool)
        .await?;
        if linked == 0 {
            return Err(AppError::Validation(
                "pass requires evidence linked to this requirement".into(),
            ));
        }
    }
    let ts = now();
    let procedure =
        nonempty(body.procedure.as_deref()).or_else(|| requirement.verification_procedure.clone());
    crate::sql!(
        "UPDATE security_requirements SET status=?, verification_method=?, verification_procedure=?, verified_by=?, verified_at=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(status)
    .bind(&method)
    .bind(&procedure)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "requirement",
        Some(id),
        "verify",
        None,
        json!({"result": result, "method": method, "notes": body.notes}),
    )
    .await?;
    get_security_requirement(pool, ctx, id).await
}

/// The `Threat -> Requirement -> Control -> Verification` chain, derived from the rows that
/// already exist so the projection cannot disagree with them.
pub async fn requirement_coverage(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<RequirementCoverage> {
    let _ = get_model(pool, ctx, model_id).await?;
    type Row = (
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT q.id, q.code, q.title, q.status, q.threat_id, q.control_implementation_id,
                (SELECT ci.status FROM control_implementations ci
                  WHERE ci.id = q.control_implementation_id) AS control_status,
                (SELECT COUNT(*) FROM verifications v
                  WHERE v.implementation_id = q.control_implementation_id
                    AND v.organization_id = q.organization_id
                    AND v.result = 'pass') AS verified_controls,
                (SELECT COUNT(*) FROM evidence e
                  WHERE e.organization_id = q.organization_id
                    AND e.related_type = 'requirement' AND e.related_id = q.id) AS evidence_count
         FROM security_requirements q
         WHERE q.organization_id = ? AND q.model_id = ?
         ORDER BY q.code",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;

    let mut summary = RequirementCoverageSummary {
        requirements: rows.len() as i64,
        unsatisfied: 0,
        verified: 0,
        without_control: 0,
        without_threat: 0,
    };
    let mut requirements = Vec::with_capacity(rows.len());
    #[allow(clippy::type_complexity)]
    for (
        requirement_id,
        code,
        title,
        status,
        threat_id,
        control_implementation_id,
        control_status,
        verified_controls,
        evidence_count,
    ) in rows
    {
        let has_control = control_implementation_id.is_some();
        if !has_control {
            summary.without_control += 1;
        }
        if threat_id.is_none() {
            summary.without_threat += 1;
        }
        if status == "verified" {
            summary.verified += 1;
        }
        // A requirement is satisfied only when the control behind it exists and has passed
        // verification; a `verified` requirement with nothing behind it is the one state a
        // reviewer must not miss, so it is counted rather than hidden.
        let unsatisfied = !has_control || verified_controls == 0;
        if unsatisfied {
            summary.unsatisfied += 1;
        }
        requirements.push(RequirementCoverageRow {
            requirement_id,
            code,
            title,
            status,
            threat_id,
            control_implementation_id,
            has_control,
            control_status,
            verified_controls,
            evidence_count,
            unsatisfied,
        });
    }
    Ok(RequirementCoverage {
        requirements,
        summary,
    })
}

/// Why the model may need modelling again: the workspace has moved on since the last analysis.
///
/// The platform already re-runs the rules on a schedule or on a save, but nothing said *what*
/// changed. This compares the revision the last successful analysis read against the current one
/// and names the changes the modelling flow cares about, so a team can decide to re-model rather
/// than discover the drift later. It is advisory: nothing is blocked.
pub async fn remodel_signals(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<RemodelSignals> {
    let _ = get_model(pool, ctx, model_id).await?;
    let current: Option<(String, String)> = sqlx::query_as(crate::db::translate(
        "SELECT id, snapshot_json FROM model_revisions WHERE model_id=? ORDER BY revision_number DESC LIMIT 1",
    ).as_ref())
    .bind(model_id)
    .fetch_optional(pool)
    .await?;
    let analyzed_id: Option<String> = crate::sql_scalar!(
        "SELECT revision_id FROM analysis_runs
         WHERE model_id=? AND organization_id=? AND status='succeeded' AND revision_id IS NOT NULL
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((current_id, current_json)) = current else {
        return Ok(RemodelSignals {
            analyzed_revision: analyzed_id,
            current_revision: None,
            signals: Vec::new(),
        });
    };
    let analyzed_json: Option<String> = match analyzed_id.as_deref() {
        Some(id) => {
            crate::sql_scalar!(
                "SELECT snapshot_json FROM model_revisions WHERE id=? AND model_id=?",
            )
            .bind(id)
            .bind(model_id)
            .fetch_optional(pool)
            .await?
        }
        None => None,
    };
    let Some(analyzed_json) = analyzed_json else {
        // Nothing has been analysed yet, so there is no baseline to drift from.
        return Ok(RemodelSignals {
            analyzed_revision: None,
            current_revision: Some(current_id),
            signals: Vec::new(),
        });
    };
    let before = CanonicalModel::from_json(&analyzed_json).map_err(|err| {
        AppError::Internal(format!("stored revision is not a canonical model: {err}"))
    })?;
    let after = CanonicalModel::from_json(&current_json).map_err(|err| {
        AppError::Internal(format!("stored revision is not a canonical model: {err}"))
    })?;
    // Inventory is not part of an architecture save, so a revision snapshot cannot be the
    // baseline for it. The live rows are compared against the ones the analysis actually read.
    let live_assets: Vec<Value> = crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|asset| {
        json!({
            "id": asset.id,
            "name": asset.name,
            "classification": asset.classification,
            "asset_class": asset.asset_class,
            "confidentiality": asset.confidentiality,
            "integrity": asset.integrity,
            "availability": asset.availability,
        })
    })
    .collect();
    let live_data: Vec<Value> = crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|row| {
        json!({
            "id": row.id,
            "name": row.name,
            "classification": row.classification,
            "sensitivity": row.sensitivity,
            "asset_class": row.asset_class,
            "confidentiality": row.confidentiality,
            "integrity": row.integrity,
            "availability": row.availability,
        })
    })
    .collect();
    let mut signals = Vec::new();

    let before_elements: std::collections::HashSet<&str> =
        before.elements.iter().map(|el| el.id.as_str()).collect();
    for element in after
        .elements
        .iter()
        .filter(|element| !before_elements.contains(element.id.as_str()))
    {
        if element
            .properties
            .get("internet_exposed")
            .and_then(Value::as_bool)
            == Some(true)
        {
            signals.push(RemodelSignal {
                kind: "new_internet_entry".into(),
                detail: format!("`{}` is a new internet-facing component", element.name),
                subject_id: element.id.clone(),
            });
        }
    }

    // Authentication or authorization recorded differently is the change `docs/03` calls out as
    // a reason to model again, so a flip in either direction is a signal.
    let before_props: std::collections::HashMap<&str, &Value> = before
        .elements
        .iter()
        .map(|element| (element.id.as_str(), &element.properties))
        .collect();
    for element in &after.elements {
        let Some(previous) = before_props.get(element.id.as_str()) else {
            continue;
        };
        for key in ["authentication", "authorization"] {
            if previous.get(key) != element.properties.get(key) {
                signals.push(RemodelSignal {
                    kind: "auth_change".into(),
                    detail: format!("`{}` changed its {} input", element.name, key),
                    subject_id: element.id.clone(),
                });
            }
        }
    }

    let record_ids = |items: &[Value]| -> std::collections::HashSet<String> {
        items
            .iter()
            .filter_map(|item| item.get("id").and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    };
    let before_data = record_ids(&before.data);
    for record in &live_data {
        let Some(id) = record.get("id").and_then(Value::as_str) else {
            continue;
        };
        if before_data.contains(id) {
            continue;
        }
        let name = record
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(id)
            .to_string();
        if is_sensitive_record(record) {
            signals.push(RemodelSignal {
                kind: "new_sensitive_data".into(),
                detail: format!("`{name}` is newly recorded at sensitivity or high CIA"),
                subject_id: id.to_string(),
            });
        }
    }
    let before_assets = record_ids(&before.assets);
    for record in &live_assets {
        let Some(id) = record.get("id").and_then(Value::as_str) else {
            continue;
        };
        if before_assets.contains(id) {
            continue;
        }
        let name = record
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(id)
            .to_string();
        let class = record.get("asset_class").and_then(Value::as_str);
        match class {
            Some("credential" | "key" | "privilege") => signals.push(RemodelSignal {
                kind: "new_credential".into(),
                detail: format!("`{name}` is a new {} asset", class.unwrap_or("credential")),
                subject_id: id.to_string(),
            }),
            Some("third_party") => signals.push(RemodelSignal {
                kind: "new_third_party".into(),
                detail: format!("`{name}` is a new third-party dependency"),
                subject_id: id.to_string(),
            }),
            _ => {
                if is_sensitive_record(record) {
                    signals.push(RemodelSignal {
                        kind: "new_sensitive_data".into(),
                        detail: format!("`{name}` is newly recorded at sensitivity or high CIA"),
                        subject_id: id.to_string(),
                    });
                }
            }
        }
    }

    let arch = before.diff_architecture(&after);
    let changed = arch.elements.added.len()
        + arch.elements.removed.len()
        + arch.elements.changed.len()
        + arch.flows.added.len()
        + arch.flows.removed.len()
        + arch.flows.changed.len()
        + arch.boundaries.added.len()
        + arch.boundaries.removed.len()
        + arch.boundaries.changed.len();
    if changed > 0 && signals.is_empty() {
        signals.push(RemodelSignal {
            kind: "architecture_changed".into(),
            detail: format!("{changed} architecture change(s) since the last analysis"),
            subject_id: model_id.to_string(),
        });
    }

    Ok(RemodelSignals {
        analyzed_revision: analyzed_id,
        current_revision: Some(current_id),
        signals,
    })
}

/// A record whose stored classification, sensitivity, or CIA expectation needs protecting.
fn is_sensitive_record(record: &Value) -> bool {
    const LEVELS: &[&str] = &["confidential", "restricted", "secret", "high", "critical"];
    ["sensitivity", "classification"].into_iter().any(|key| {
        record
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| LEVELS.contains(&value.trim().to_ascii_lowercase().as_str()))
    }) || ["confidentiality", "integrity", "availability"]
        .into_iter()
        .any(|key| {
            record
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("high"))
        })
}

pub async fn create_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateRisk,
) -> AppResult<RiskView> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let title = body.title.trim();
    if title.is_empty() {
        return Err(AppError::Validation("title is required".into()));
    }
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    // A breakdown for another method, or a value outside this method's range, is rejected rather
    // than clamped: a stored score always equals the breakdown the analyst submitted.
    let scored = score_risk_breakdown(&def, &body.breakdown)?;
    let mut threat_id = nonempty(body.threat_id.as_deref());
    let scenario_id = nonempty(body.scenario_id.as_deref());
    if let Some(scenario_id) = scenario_id.as_deref() {
        let parent: Option<String> = crate::sql_scalar!(
            "SELECT t.id FROM threat_scenarios s
             JOIN threats t ON t.id = s.threat_id AND t.organization_id = s.organization_id
             WHERE s.id=? AND s.organization_id=? AND t.model_id=?",
        )
        .bind(scenario_id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .fetch_optional(pool)
        .await?;
        let Some(parent) = parent else {
            return Err(AppError::Validation(
                "scenario is not on this threat model".into(),
            ));
        };
        if let Some(requested) = threat_id.as_deref() {
            if requested != parent {
                return Err(AppError::Validation(
                    "scenario does not belong to this threat".into(),
                ));
            }
        } else {
            threat_id = Some(parent);
        }
    } else if let Some(threat_id) = threat_id.as_deref() {
        let exists: Option<String> = crate::sql_scalar!(
            "SELECT id FROM threats WHERE id=? AND model_id=? AND organization_id=?",
        )
        .bind(threat_id)
        .bind(model_id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?;
        if exists.is_none() {
            return Err(AppError::Validation(
                "threat is not on this threat model".into(),
            ));
        }
    }
    let breakdown_json = risk_breakdown_json(&scored.breakdown)?;
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO risks (id, organization_id, model_id, threat_id, scenario_id, title, status, scoring_method, calculated_breakdown_json, calculated_score, final_score, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&threat_id)
    .bind(&scenario_id)
    .bind(title)
    .bind(def.method.as_str())
    .bind(&breakdown_json)
    .bind(scored.score)
    .bind(scored.score)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(&id),
        "create",
        None,
        json!({
            "model_id": model_id,
            "scenario_id": scenario_id,
            "threat_id": threat_id,
            "scoring_method": def.method.as_str(),
        }),
    )
    .await?;
    risk_view(pool, ctx, &id).await
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub async fn override_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: RiskOverride,
) -> AppResult<RiskView> {
    let current = get_risk(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::RiskOverride).await?;
    let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    // An override keeps the risk's own method. Scoring it with another method would compare a
    // DREAD sum against a CVSS base score; re-score the whole model instead.
    let risk_method = risk_engine::RiskMethod::from_key(&current.scoring_method);
    if risk_method != def.method {
        return Err(AppError::Validation(format!(
            "risk was scored with `{}` and the active risk model scores with `{}`; re-score the model instead of overriding across methods",
            risk_method.as_str(),
            def.method.as_str()
        )));
    }
    // The breakdown has to satisfy the method's own ranges, matching `create_risk`. A factor
    // outside 1..10 is rejected rather than clamped and stored as if the analyst had said so.
    let scored = score_risk_breakdown(&def, &body.breakdown)?;
    // Talking a risk down is the override that needs a justification on the record. An
    // escalation is recorded with the same shape so the two directions stay comparable.
    let downgrade = scored.score < current.calculated_score;
    if downgrade && body.reason.trim().is_empty() {
        return Err(AppError::Validation(
            "a risk downgrade requires an override reason".into(),
        ));
    }
    let ts = now();
    let direction = if downgrade { "down" } else { "up" };
    let breakdown_json = risk_breakdown_json(&scored.breakdown)?;
    crate::sql!(
        "UPDATE risks SET override_breakdown_json=?, override_score=?, final_score=?, override_reason=?, overridden_by=?, overridden_at=?, override_direction=?, updated_at=?
         WHERE id=? AND organization_id=?",
    )
    .bind(&breakdown_json)
    .bind(scored.score)
    .bind(scored.score)
    .bind(nonempty(Some(&body.reason)))
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(direction)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(id),
        "override",
        None,
        json!({"reason": body.reason, "direction": direction, "scoring_method": risk_method.as_str()}),
    )
    .await?;
    risk_view(pool, ctx, id).await
}

async fn get_risk(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<Risk> {
    crate::sql_as!(Risk, "SELECT * FROM risks WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("risk".into()))
}

/// What a re-score did, so the caller can say so without re-reading the audit log.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RiskRescore {
    pub risk: RiskView,
    /// The method the risk is scored with now.
    pub scoring_method: risk_engine::RiskMethod,
    /// The total it held before this call.
    pub previous_score: i64,
    /// The method it held before this call.
    pub previous_method: risk_engine::RiskMethod,
    /// Whether this was the risk's first re-score, which is when `original_*` is recorded.
    pub first_rescore: bool,
    /// Set when an override was discarded because it belonged to another method and the caller did
    /// not ask to keep it. Clearing it is reported rather than silent: the analyst's figure is gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared_override_reason: Option<String>,
}

/// Scores an existing risk again under the given model, keeping the first score as history.
///
/// This is what makes a model change survivable. An override deliberately keeps the risk's own
/// method — comparing a DREAD sum with a CVSS base score is meaningless — so once an organization
/// switches default models its existing risks cannot be overridden at all. Re-scoring is the
/// explicit, audited way to bring a risk onto another method.
///
/// The first re-score records the old method, breakdown, and total in `original_*`; later ones
/// leave it alone, so `original_*` always means the same thing. An override belongs to the method
/// it was made with, so re-scoring into another method clears it — unless the caller asks to keep
/// it, which is refused when the methods differ rather than silently kept or silently dropped.
pub async fn rescore_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    target: Option<&str>,
    submitted: &risk_engine::RiskBreakdown,
    keep_override: bool,
) -> AppResult<RiskRescore> {
    let current = get_risk(pool, ctx, id).await?;
    // Changing which numbers a risk carries is the same authority as changing them by hand.
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::RiskOverride).await?;
    let def = match target.map(str::trim).filter(|value| !value.is_empty()) {
        Some(target) => v1::risk_model_def(pool, &ctx.organization_id, target).await?,
        None => v1::default_risk_def(pool, &ctx.organization_id).await?,
    };
    let scored = score_risk_breakdown(&def, submitted)?;
    let previous_method = risk_engine::RiskMethod::from_key(&current.scoring_method);
    let previous_score = current.calculated_score;

    // An override was made with the risk's own method; carrying it onto another one would compare
    // two scales.
    let override_belongs_to_another_method =
        current.override_score.is_some() && previous_method != scored.breakdown.method();
    if override_belongs_to_another_method && keep_override {
        return Err(AppError::Validation(format!(
            "the existing override was made with `{}` and cannot be kept on a `{}` score; discard it or re-score within `{}`",
            previous_method.as_str(),
            scored.breakdown.method().as_str(),
            previous_method.as_str()
        )));
    }
    let cleared_override_reason = if override_belongs_to_another_method {
        current.override_reason.clone()
    } else {
        None
    };

    let breakdown_json = risk_breakdown_json(&scored.breakdown)?;
    let ts = now();
    let first_rescore = current.original_score.is_none();
    if first_rescore {
        // The first re-score is what preserves the original, so it is written before the calculated
        // columns are overwritten.
        crate::sql!(
            "UPDATE risks SET original_scoring_method=?, original_breakdown_json=?, original_score=? WHERE id=? AND organization_id=?",
        )
        .bind(&current.scoring_method)
        .bind(&current.calculated_breakdown_json)
        .bind(current.calculated_score)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    // An override that survives (same method, or the caller kept it) stays the final score.
    let keep = current.override_score.is_some() && !override_belongs_to_another_method;
    let (override_breakdown, override_score, override_reason, overridden_by, overridden_at) =
        if keep {
            (
                current.override_breakdown_json.clone(),
                current.override_score,
                current.override_reason.clone(),
                current.overridden_by.clone(),
                current.overridden_at.clone(),
            )
        } else {
            (None, None, None, None, None)
        };
    let final_score = override_score.unwrap_or(scored.score);
    crate::sql!(
        "UPDATE risks SET scoring_method=?, calculated_breakdown_json=?, calculated_score=?, override_breakdown_json=?, override_score=?, override_reason=?, overridden_by=?, overridden_at=?, override_direction=CASE WHEN ? IS NULL THEN NULL ELSE override_direction END, final_score=?, rescored_by=?, rescored_at=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(scored.breakdown.method().as_str())
    .bind(&breakdown_json)
    .bind(scored.score)
    .bind(&override_breakdown)
    .bind(override_score)
    .bind(&override_reason)
    .bind(&overridden_by)
    .bind(&overridden_at)
    .bind(override_score)
    .bind(final_score)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(id),
        "rescore",
        None,
        json!({
            "from_method": previous_method.as_str(),
            "from_score": previous_score,
            "to_method": scored.breakdown.method().as_str(),
            "to_score": scored.score,
            "first_rescore": first_rescore,
            // Reported so the audit explains where an analyst's figure went.
            "cleared_override": cleared_override_reason,
        }),
    )
    .await?;
    Ok(RiskRescore {
        risk: risk_view(pool, ctx, id).await?,
        scoring_method: scored.breakdown.method(),
        previous_score,
        previous_method,
        first_rescore,
        cleared_override_reason,
    })
}

pub async fn treat_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: RiskTreat,
) -> AppResult<RiskView> {
    let strategy = body.strategy.trim().to_ascii_lowercase();
    let status = match strategy.as_str() {
        "accept" => "accepted",
        "reject" => "rejected",
        "mitigate" | "avoid" | "transfer" => "treatment_planned",
        _ => {
            return Err(AppError::Validation(
                "treatment strategy must be mitigate, accept, avoid, transfer, or reject".into(),
            ))
        }
    };
    let current = get_risk(pool, ctx, id).await?;
    // Accepting a risk is the one strategy that needs an authority and a justification, so it
    // matches the override permission rather than the plain write a treatment otherwise needs.
    let permission = if strategy == "accept" {
        Permission::RiskOverride
    } else {
        Permission::ModelWrite
    };
    let _ = get_model_for(pool, ctx, &current.model_id, permission).await?;
    let notes = nonempty(body.notes.as_deref());
    let expires_at = normalize_acceptance_expiry(body.accept_expires_at.as_deref())?;
    if strategy == "accept" && notes.is_none() {
        return Err(AppError::Validation(
            "accepting a risk requires a reason".into(),
        ));
    }
    let ts = now();
    crate::sql!(
        "INSERT INTO risk_treatments (id, organization_id, risk_id, strategy, status, notes, created_by, created_at, accept_expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(id)
    .bind(&strategy)
    .bind(status)
    .bind(&notes)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&expires_at)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE risks SET status=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(status)
        .bind(ts)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(id),
        "treat",
        None,
        json!({"strategy": strategy, "accept_expires_at": expires_at}),
    )
    .await?;
    // Controls are often verified before the treatment is recorded. Re-check now so a
    // mitigate decision on already settled controls closes the risk instead of leaving it
    // treatment_planned with nothing left to verify.
    if strategy == "mitigate" {
        if let Some(threat_id) = current
            .threat_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reevaluate_mitigate_risks_for_threats(
                pool,
                ctx,
                &current.model_id,
                &[threat_id.to_string()],
            )
            .await?;
        }
    }
    // Accept and reject close the risk decision itself. Clear the accepted-candidate twin
    // finding/remediation so the release gate is not left stranded on tracking rows the
    // same way mitigate already does when controls settle.
    if matches!(strategy.as_str(), "accept" | "reject") {
        resolve_findings_for_closed_risk(pool, ctx, id).await?;
    }
    risk_view(pool, ctx, id).await
}

const RISK_STATUSES: &[&str] = &[
    "open",
    "in_review",
    "treatment_planned",
    "mitigated",
    "verified",
    "accepted",
    "false_positive",
    "rejected",
    "deferred",
];

pub async fn patch_risk_status(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchRiskStatus,
) -> AppResult<RiskView> {
    let status = body.status.trim().to_ascii_lowercase();
    if !RISK_STATUSES.contains(&status.as_str()) {
        return Err(AppError::Validation(
            "risk status must be open, in_review, treatment_planned, mitigated, verified, accepted, false_positive, rejected, or deferred"
                .into(),
        ));
    }
    let current = get_risk(pool, ctx, id).await?;
    // `accepted` is a risk decision however it is recorded, so it needs the acceptance
    // authority and a reason here too; the plain status path cannot be the soft way in.
    let permission = if status == "accepted" {
        Permission::RiskOverride
    } else {
        Permission::ModelWrite
    };
    let _ = get_model_for(pool, ctx, &current.model_id, permission).await?;
    let notes = nonempty(body.notes.as_deref());
    if status == "accepted" && notes.is_none() {
        return Err(AppError::Validation(
            "accepting a risk requires a reason".into(),
        ));
    }
    let last_strategy: Option<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT strategy FROM risk_treatments
         WHERE risk_id=? AND organization_id=?
         ORDER BY created_at DESC LIMIT 1",
        )
        .as_ref(),
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let strategy = last_strategy
        .map(|row| row.0)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lifecycle".into());
    let ts = now();
    crate::sql!(
        "INSERT INTO risk_treatments (id, organization_id, risk_id, strategy, status, notes, created_by, created_at, accept_expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(id)
    .bind(&strategy)
    .bind(&status)
    .bind(&notes)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(normalize_acceptance_expiry(body.accept_expires_at.as_deref())?)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE risks SET status=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(&status)
        .bind(&ts)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(id),
        "status",
        None,
        json!({"status": status, "notes": notes}),
    )
    .await?;
    let previous = current.status.as_str();
    let closing = matches!(
        status.as_str(),
        "mitigated" | "verified" | "accepted" | "false_positive" | "rejected"
    );
    let reopening = matches!(
        status.as_str(),
        "open" | "in_review" | "treatment_planned" | "deferred"
    ) && matches!(
        previous,
        "mitigated" | "verified" | "accepted" | "false_positive" | "rejected"
    );
    if closing {
        resolve_findings_for_closed_risk(pool, ctx, id).await?;
    }
    if reopening {
        reopen_findings_for_reopened_risk(pool, ctx, id).await?;
    }
    // Manually parking a risk as treatment_planned should still close when mitigate/lifecycle
    // controls are already settled (avoid/transfer stay planned).
    if status == "treatment_planned" {
        if let Some(threat_id) = current
            .threat_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reevaluate_mitigate_risks_for_threats(
                pool,
                ctx,
                &current.model_id,
                &[threat_id.to_string()],
            )
            .await?;
        }
    }
    risk_view(pool, ctx, id).await
}

pub async fn list_risk_treatments(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<Vec<RiskTreatment>> {
    let current = get_risk(pool, ctx, id).await?;
    let _ = get_model(pool, ctx, &current.model_id).await?;
    Ok(crate::sql_as!(RiskTreatment,
        "SELECT * FROM risk_treatments WHERE risk_id=? AND organization_id=? ORDER BY created_at ASC",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_control_verifications(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<Vec<ControlVerification>> {
    let control = get_control(pool, ctx, id).await?;
    let _ = get_model(pool, ctx, &control.model_id).await?;
    Ok(crate::sql_as!(ControlVerification,
        "SELECT * FROM verifications WHERE implementation_id=? AND organization_id=? ORDER BY created_at ASC",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_controls(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ControlImplementation>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(ControlImplementation,
        "SELECT * FROM control_implementations WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_control(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateControl,
) -> AppResult<ControlImplementation> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO control_implementations (id, organization_id, model_id, control_id, threat_id, status, notes, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'not_implemented', ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&body.control_id)
    .bind(&body.threat_id)
    .bind(&body.notes)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    if let Some(threat_id) = body
        .threat_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        link_control_threat_row(pool, &id, threat_id).await?;
    }
    let created = get_control(pool, ctx, &id).await?;
    // A new unsettled control after mitigation must reopen the mitigate loop.
    if created
        .threat_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        reevaluate_mitigate_risks_after_control_change(pool, ctx, &created).await?;
    }
    Ok(created)
}

async fn get_control(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<ControlImplementation> {
    crate::sql_as!(
        ControlImplementation,
        "SELECT * FROM control_implementations WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("control".into()))
}

pub async fn verify_control(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: VerifyControl,
) -> AppResult<ControlImplementation> {
    let control = get_control(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &control.model_id, Permission::ControlVerify).await?;
    let result = body.result.trim().to_ascii_lowercase();
    let status = match result.as_str() {
        "pass" => "verified",
        "partial" | "partially_implemented" => "partially_implemented",
        "fail" | "failed" => "failed",
        _ => {
            return Err(AppError::Validation(
                "verification result must be pass, partial, or fail".into(),
            ))
        }
    };
    let control = get_control(pool, ctx, id).await?;
    if result == "pass" {
        let required: Option<String> = crate::sql_scalar!(
            "SELECT evidence_requirements FROM controls
             WHERE control_id=? AND (organization_id IS NULL OR organization_id=?)
             ORDER BY organization_id IS NULL
             LIMIT 1",
        )
        .bind(&control.control_id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?;
        if required
            .as_deref()
            .map(str::trim)
            .is_some_and(|text| !text.is_empty())
        {
            let linked: i64 = crate::sql_scalar!(
                "SELECT COUNT(*) FROM evidence
                 WHERE organization_id=? AND related_type='control' AND related_id=?",
            )
            .bind(&ctx.organization_id)
            .bind(id)
            .fetch_one(pool)
            .await?;
            if linked == 0 {
                return Err(AppError::Validation(
                    "pass requires evidence linked to this control".into(),
                ));
            }
        }
    }
    let method = body
        .method
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    if let Some(method) = method.as_deref() {
        if !crate::domain::REQUIREMENT_VERIFICATION_METHODS.contains(&method) {
            return Err(AppError::Validation(format!(
                "verification method must be one of {}",
                crate::domain::REQUIREMENT_VERIFICATION_METHODS.join(", ")
            )));
        }
    }
    let procedure = nonempty(body.procedure.as_deref())
        .or_else(|| nonempty(body.notes.as_deref()))
        .or_else(|| method.clone());
    let ts = now();
    crate::sql!(
        "INSERT INTO verifications (id, organization_id, implementation_id, result, procedure, notes, actor_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(id)
    .bind(&result)
    .bind(&procedure)
    .bind(&body.notes)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE control_implementations SET status=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(status)
        .bind(&ts)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "control",
        Some(id),
        "verify",
        None,
        json!({"result": result, "method": method, "notes": body.notes}),
    )
    .await?;
    // Any verification result can settle or unsettle the mitigate loop: a pass may close
    // treatment_planned risks, and a fail/partial after a prior pass must reopen mitigated ones.
    reevaluate_mitigate_risks_after_control_change(pool, ctx, &control).await?;
    get_control(pool, ctx, id).await
}

/// When every control behind a `mitigate` treatment is verified, the risk is mitigated.
/// Humans still chose the treatment and supplied evidence for the pass; this only closes the
/// loop so a verified control does not leave `treatment_planned` blocking release forever.
async fn control_threat_ids(
    pool: &DbPool,
    control: &ControlImplementation,
) -> AppResult<Vec<String>> {
    let threat_ids: Vec<String> = {
        let mut ids: Vec<String> = Vec::new();
        if let Some(threat_id) = control
            .threat_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ids.push(threat_id.to_string());
        }
        let linked: Vec<(String,)> = sqlx::query_as(
            crate::db::translate(
                "SELECT threat_id FROM threat_controls WHERE control_implementation_id=?",
            )
            .as_ref(),
        )
        .bind(&control.id)
        .fetch_all(pool)
        .await?;
        for (threat_id,) in linked {
            if !ids.iter().any(|existing| existing == &threat_id) {
                ids.push(threat_id);
            }
        }
        ids
    };
    Ok(threat_ids)
}

async fn reevaluate_mitigate_risks_after_control_change(
    pool: &DbPool,
    ctx: &TenantCtx,
    control: &ControlImplementation,
) -> AppResult<()> {
    let threat_ids = control_threat_ids(pool, control).await?;
    reevaluate_mitigate_risks_for_threats(pool, ctx, &control.model_id, &threat_ids).await
}

/// Re-evaluate mitigate/lifecycle risks for the given threats after control settlement changes.
///
/// Close rules:
/// - `mitigate`: close `treatment_planned` when every linked control is settled
///   (`verified` or `not_applicable`) and at least one control exists.
/// - `lifecycle`: same, but only when controls exist (a human close with no controls stays put
///   if later reopened logic would otherwise fight it).
/// - `avoid` / `transfer` stay `treatment_planned` until a person closes them.
///
/// Reopen rules (for `mitigated` / `verified` risks):
/// - `mitigate`: reopen to `treatment_planned` when controls are missing or not all settled.
/// - `lifecycle`: reopen only when controls exist and are not all settled (no-control human
///   closes stay closed).
async fn reevaluate_mitigate_risks_for_threats(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    threat_ids: &[String],
) -> AppResult<()> {
    for threat_id in threat_ids {
        let threat_id = threat_id.as_str();
        let risks: Vec<(String, String)> = sqlx::query_as(
            crate::db::translate(
                "SELECT id, status FROM risks
             WHERE organization_id=? AND model_id=? AND threat_id=?
               AND status IN ('treatment_planned', 'mitigated', 'verified')",
            )
            .as_ref(),
        )
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(threat_id)
        .fetch_all(pool)
        .await?;
        for (risk_id, status) in risks {
            let strategy = latest_risk_strategy(pool, ctx, &risk_id)
                .await?
                .unwrap_or_else(|| "lifecycle".into());
            let (total, settled) =
                control_settlement_counts(pool, ctx, model_id, threat_id).await?;
            let all_settled = total > 0 && settled >= total;
            match status.as_str() {
                "treatment_planned" => {
                    let can_close = match strategy.as_str() {
                        "mitigate" => all_settled,
                        "lifecycle" => all_settled,
                        _ => false,
                    };
                    if can_close {
                        close_risk_as_mitigated(pool, ctx, &risk_id, &strategy, "controls_settled")
                            .await?;
                    }
                }
                "mitigated" | "verified" => {
                    let should_reopen = match strategy.as_str() {
                        "mitigate" => total == 0 || settled < total,
                        "lifecycle" => total > 0 && settled < total,
                        _ => false,
                    };
                    if should_reopen {
                        reopen_risk_as_treatment_planned(
                            pool,
                            ctx,
                            &risk_id,
                            &strategy,
                            "controls_unsettled",
                        )
                        .await?;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

async fn latest_risk_strategy(
    pool: &DbPool,
    ctx: &TenantCtx,
    risk_id: &str,
) -> AppResult<Option<String>> {
    let strategy: Option<String> = crate::sql_scalar!(
        "SELECT strategy FROM risk_treatments
         WHERE risk_id=? AND organization_id=?
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(risk_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(strategy.filter(|s| !s.trim().is_empty()))
}

async fn control_settlement_counts(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    threat_id: &str,
) -> AppResult<(i64, i64)> {
    let counts: (i64, i64) = sqlx::query_as(
        crate::db::translate(
            "SELECT
                    (SELECT COUNT(*) FROM control_implementations ci
                      WHERE ci.organization_id = ? AND ci.model_id = ?
                        AND (ci.threat_id = ?
                             OR EXISTS (SELECT 1 FROM threat_controls tc
                                         WHERE tc.threat_id = ?
                                           AND tc.control_implementation_id = ci.id))),
                    (SELECT COUNT(*) FROM control_implementations ci
                      WHERE ci.organization_id = ? AND ci.model_id = ?
                        AND ci.status IN ('verified', 'not_applicable')
                        AND (ci.threat_id = ?
                             OR EXISTS (SELECT 1 FROM threat_controls tc
                                         WHERE tc.threat_id = ?
                                           AND tc.control_implementation_id = ci.id)))",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(threat_id)
    .bind(threat_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(threat_id)
    .bind(threat_id)
    .fetch_one(pool)
    .await?;
    Ok(counts)
}

async fn close_risk_as_mitigated(
    pool: &DbPool,
    ctx: &TenantCtx,
    risk_id: &str,
    strategy: &str,
    reason: &str,
) -> AppResult<()> {
    let ts = now();
    let strategy = if strategy.trim().is_empty() {
        "mitigate"
    } else {
        strategy
    };
    crate::sql!(
        "INSERT INTO risk_treatments (id, organization_id, risk_id, strategy, status, notes, created_by, created_at, accept_expires_at)
         VALUES (?, ?, ?, ?, 'mitigated', ?, ?, ?, NULL)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(risk_id)
    .bind(strategy)
    .bind(format!("Auto-closed after settled mitigating controls ({reason})"))
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql!(
        "UPDATE risks SET status='mitigated', updated_at=? WHERE id=? AND organization_id=?"
    )
    .bind(&ts)
    .bind(risk_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(risk_id),
        "status",
        None,
        json!({"status": "mitigated", "reason": reason}),
    )
    .await?;
    resolve_findings_for_closed_risk(pool, ctx, risk_id).await?;
    Ok(())
}

/// Findings spawned from the same accepted candidate share the risk id. Once that risk is
/// closed (mitigated, verified, accepted, rejected, or false_positive), those findings and
/// their unfinished remediation tasks are resolved so the release gate is not blocked by the
/// twin tracking row the accept step created. Unfinished means `open` or `in_progress`.
async fn resolve_findings_for_closed_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    risk_id: &str,
) -> AppResult<()> {
    let ts = now();
    let findings: Vec<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id FROM findings
         WHERE organization_id=? AND risk_id=? AND source='accepted_candidate'
           AND status IN ('open', 'in_progress')",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(risk_id)
    .fetch_all(pool)
    .await?;
    for (finding_id,) in findings {
        crate::sql!(
            "UPDATE findings SET status='resolved', updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(&ts)
        .bind(&finding_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
        crate::sql!(
            "UPDATE remediation_tasks SET status='done', updated_at=?
             WHERE organization_id=? AND finding_id=? AND status IN ('open', 'in_progress')",
        )
        .bind(&ts)
        .bind(&ctx.organization_id)
        .bind(&finding_id)
        .execute(pool)
        .await?;
        audit(
            pool,
            Some(&ctx.organization_id),
            Some(&ctx.user_id),
            "finding",
            Some(&finding_id),
            "status",
            None,
            json!({"status": "resolved", "reason": "linked_risk_closed"}),
        )
        .await?;
    }
    Ok(())
}

async fn reopen_risk_as_treatment_planned(
    pool: &DbPool,
    ctx: &TenantCtx,
    risk_id: &str,
    strategy: &str,
    reason: &str,
) -> AppResult<()> {
    let ts = now();
    let strategy = if strategy.trim().is_empty() {
        "mitigate"
    } else {
        strategy
    };
    crate::sql!(
        "INSERT INTO risk_treatments (id, organization_id, risk_id, strategy, status, notes, created_by, created_at, accept_expires_at)
         VALUES (?, ?, ?, ?, 'treatment_planned', ?, ?, ?, NULL)",
    )
    .bind(new_id())
    .bind(&ctx.organization_id)
    .bind(risk_id)
    .bind(strategy)
    .bind(format!("Reopened after linked controls became unsettled ({reason})"))
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql!(
        "UPDATE risks SET status='treatment_planned', updated_at=? WHERE id=? AND organization_id=?"
    )
    .bind(&ts)
    .bind(risk_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(risk_id),
        "status",
        None,
        json!({"status": "treatment_planned", "reason": reason, "strategy": strategy}),
    )
    .await?;
    reopen_findings_for_reopened_risk(pool, ctx, risk_id).await?;
    Ok(())
}

/// When a mitigated risk reopens, its accepted-candidate findings that were auto-resolved come
/// back to open work. Explicitly closed findings stay closed.
async fn reopen_findings_for_reopened_risk(
    pool: &DbPool,
    ctx: &TenantCtx,
    risk_id: &str,
) -> AppResult<()> {
    let ts = now();
    let findings: Vec<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id FROM findings
         WHERE organization_id=? AND risk_id=? AND source='accepted_candidate'
           AND status='resolved'",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(risk_id)
    .fetch_all(pool)
    .await?;
    for (finding_id,) in findings {
        crate::sql!(
            "UPDATE findings SET status='open', updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(&ts)
        .bind(&finding_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
        crate::sql!(
            "UPDATE remediation_tasks SET status='open', updated_at=?
             WHERE organization_id=? AND finding_id=? AND status='done'",
        )
        .bind(&ts)
        .bind(&ctx.organization_id)
        .bind(&finding_id)
        .execute(pool)
        .await?;
        audit(
            pool,
            Some(&ctx.organization_id),
            Some(&ctx.user_id),
            "finding",
            Some(&finding_id),
            "status",
            None,
            json!({"status": "open", "reason": "linked_risk_reopened"}),
        )
        .await?;
    }
    Ok(())
}

const CONTROL_STATUSES: &[&str] = &[
    "not_implemented",
    "partially_implemented",
    "implemented",
    "verified",
    "not_applicable",
    "failed",
];

async fn link_control_threat_row(
    pool: &DbPool,
    implementation_id: &str,
    threat_id: &str,
) -> AppResult<()> {
    crate::sql!(
        "INSERT INTO threat_controls (threat_id, control_implementation_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(threat_id)
    .bind(implementation_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn patch_control(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchControl,
) -> AppResult<ControlImplementation> {
    let current = get_control(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;
    let status = match body
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(next) => {
            let next = next.to_ascii_lowercase();
            if !CONTROL_STATUSES.contains(&next.as_str()) {
                return Err(AppError::Validation(
                    "control status must be not_implemented, partially_implemented, implemented, verified, not_applicable, or failed"
                        .into(),
                ));
            }
            // `verified` claims a control was checked, and the check is what requires the
            // evidence. Recording it as a status would step around that gate, so it has to go
            // through the verification endpoint.
            if next == "verified" {
                return Err(AppError::Validation(
                    "record a verification result instead of setting status=verified".into(),
                ));
            }
            next
        }
        None => current.status.clone(),
    };
    let owner = match &body.owner {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => current.owner.clone(),
    };
    let notes = match &body.notes {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => current.notes.clone(),
    };
    if body.status.is_none() && body.owner.is_none() && body.notes.is_none() {
        return Err(AppError::Validation(
            "status, owner, or notes is required".into(),
        ));
    }
    let ts = now();
    crate::sql!(
        "UPDATE control_implementations SET status=?, owner=?, notes=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&status)
    .bind(&owner)
    .bind(&notes)
    .bind(&ts)
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "control",
        Some(id),
        "patch",
        None,
        json!({"status": status, "owner": owner}),
    )
    .await?;
    // Status changes settle or unsettle the mitigate loop (N/A closes; failed/implemented reopens).
    if body.status.is_some() {
        let control = get_control(pool, ctx, id).await?;
        reevaluate_mitigate_risks_after_control_change(pool, ctx, &control).await?;
    }
    get_control(pool, ctx, id).await
}

pub async fn list_control_threats(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<Vec<Threat>> {
    let current = get_control(pool, ctx, id).await?;
    let _ = get_model(pool, ctx, &current.model_id).await?;
    let mut ids: Vec<String> = crate::sql_as!(
        (String,),
        "SELECT threat_id FROM threat_controls WHERE control_implementation_id=?",
    )
    .bind(id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|row| row.0)
    .collect();
    if let Some(primary) = current.threat_id {
        if !ids.iter().any(|existing| existing == &primary) {
            ids.push(primary);
        }
    }
    let mut threats = Vec::new();
    for threat_id in ids {
        if let Some(threat) = crate::sql_as!(
            Threat,
            "SELECT * FROM threats WHERE id=? AND organization_id=?"
        )
        .bind(&threat_id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        {
            threats.push(threat);
        }
    }
    Ok(threats)
}

pub async fn link_control_threat(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: LinkControlThreat,
) -> AppResult<Vec<Threat>> {
    let current = get_control(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;
    let threat_id = body.threat_id.trim();
    if threat_id.is_empty() {
        return Err(AppError::Validation("threat_id is required".into()));
    }
    let threat = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(threat_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("threat".into()))?;
    if threat.model_id != current.model_id {
        return Err(AppError::NotFound("threat".into()));
    }
    link_control_threat_row(pool, id, threat_id).await?;
    if current.threat_id.is_none() {
        crate::sql!(
            "UPDATE control_implementations SET threat_id=? WHERE id=? AND organization_id=?",
        )
        .bind(threat_id)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    // A control verified before it was attached to the threat settles that threat's mitigate
    // risks only once the link exists.
    let linked = get_control(pool, ctx, id).await?;
    reevaluate_mitigate_risks_after_control_change(pool, ctx, &linked).await?;
    list_control_threats(pool, ctx, id).await
}

pub async fn list_findings(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<Finding>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn patch_finding(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchFinding,
) -> AppResult<Finding> {
    let status = body.status.trim().to_ascii_lowercase();
    match status.as_str() {
        "open" | "in_progress" | "resolved" | "accepted_risk" | "closed" => {}
        _ => {
            return Err(AppError::Validation(
                "finding status must be open, in_progress, resolved, accepted_risk, or closed"
                    .into(),
            ))
        }
    }
    let current = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;
    let ts = now();
    crate::sql!("UPDATE findings SET status=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(&status)
        .bind(&ts)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

// ---------------------------------------------------------------------------------------
// Record lifecycle.
//
// The core domain records can be created and updated; these are the matching removals. A record
// whose children are themselves security conclusions is refused rather than cascaded, so a delete
// can never silently take risks, findings, or controls with it. Leaf records and histories that
// only exist to describe their parent are removed with it.
// ---------------------------------------------------------------------------------------

/// Count what still points at a record so a refused delete can name every blocker at once.
async fn dependents_blocking_delete(
    pool: &DbPool,
    organization_id: &str,
    id: &str,
    checks: &[(&str, &str)],
) -> AppResult<Vec<String>> {
    let mut blocking = Vec::new();
    for (label, sql) in checks {
        let count: i64 = crate::sql_scalar!(sql)
            .bind(organization_id)
            .bind(id)
            .fetch_one(pool)
            .await?;
        if count > 0 {
            blocking.push(format!("{count} {label}"));
        }
    }
    Ok(blocking)
}

fn still_referenced(blocking: &[String], record: &str) -> AppError {
    AppError::Conflict(format!(
        "this {record} is still referenced by {}; remove or re-point them first",
        blocking.join(", ")
    ))
}

pub async fn delete_threat(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let threat = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("threat".into()))?;
    let _ = get_model_for(pool, ctx, &threat.model_id, Permission::ModelWrite).await?;

    // Scenarios and control links cascade in the schema; risks, findings and control
    // implementations do not, and taking them down with the threat would destroy conclusions the
    // analyst recorded independently.
    let blocking = dependents_blocking_delete(
        pool,
        &ctx.organization_id,
        id,
        &[
            (
                "risk(s)",
                "SELECT COUNT(*) FROM risks WHERE organization_id=? AND threat_id=?",
            ),
            (
                "finding(s)",
                "SELECT COUNT(*) FROM findings WHERE organization_id=? AND threat_id=?",
            ),
            (
                "control implementation(s)",
                "SELECT COUNT(*) FROM control_implementations WHERE organization_id=? AND threat_id=?",
            ),
        ],
    )
    .await?;
    if !blocking.is_empty() {
        return Err(still_referenced(&blocking, "threat"));
    }

    let result = crate::sql!("DELETE FROM threats WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("threat".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat",
        Some(id),
        "delete",
        None,
        json!({"model_id": threat.model_id, "title": threat.title}),
    )
    .await?;
    Ok(())
}

pub async fn delete_scenario(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let scenario = crate::sql_as!(
        ThreatScenario,
        "SELECT s.* FROM threat_scenarios s JOIN threats t ON t.id = s.threat_id
         WHERE s.id=? AND t.organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("scenario".into()))?;
    let threat = crate::sql_as!(
        Threat,
        "SELECT * FROM threats WHERE id=? AND organization_id=?"
    )
    .bind(&scenario.threat_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("scenario".into()))?;
    let _ = get_model_for(pool, ctx, &threat.model_id, Permission::ModelWrite).await?;

    // A risk may attach to a scenario, a threat, or neither, so the analyst decides whether the
    // risk survives the scenario rather than having the link dropped for them.
    let blocking = dependents_blocking_delete(
        pool,
        &ctx.organization_id,
        id,
        &[(
            "risk(s)",
            "SELECT COUNT(*) FROM risks WHERE organization_id=? AND scenario_id=?",
        )],
    )
    .await?;
    if !blocking.is_empty() {
        return Err(still_referenced(&blocking, "scenario"));
    }

    let result = crate::sql!("DELETE FROM threat_scenarios WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("scenario".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_scenario",
        Some(id),
        "delete",
        None,
        json!({"model_id": threat.model_id, "threat_id": scenario.threat_id, "title": scenario.title}),
    )
    .await?;
    Ok(())
}

pub async fn delete_risk(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let risk = crate::sql_as!(Risk, "SELECT * FROM risks WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("risk".into()))?;
    let _ = get_model_for(pool, ctx, &risk.model_id, Permission::ModelWrite).await?;

    // Treatment history only describes this risk, so it goes with it. A finding outlives the risk
    // it came from, so the link is cleared rather than the finding removed.
    crate::sql!("DELETE FROM risk_treatments WHERE organization_id=? AND risk_id=?")
        .bind(&ctx.organization_id)
        .bind(id)
        .execute(pool)
        .await?;
    crate::sql!(
        "UPDATE findings SET risk_id=NULL, updated_at=? WHERE organization_id=? AND risk_id=?",
    )
    .bind(now())
    .bind(&ctx.organization_id)
    .bind(id)
    .execute(pool)
    .await?;

    let result = crate::sql!("DELETE FROM risks WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("risk".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk",
        Some(id),
        "delete",
        None,
        json!({"model_id": risk.model_id, "title": risk.title, "final_score": risk.final_score}),
    )
    .await?;
    Ok(())
}

pub async fn delete_control(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let control = get_control(pool, ctx, id).await?;
    let _ = get_model_for(pool, ctx, &control.model_id, Permission::ModelWrite).await?;
    let threat_ids = control_threat_ids(pool, &control).await?;

    // Verification history and threat links only describe this implementation.
    crate::sql!("DELETE FROM verifications WHERE organization_id=? AND implementation_id=?")
        .bind(&ctx.organization_id)
        .bind(id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM threat_controls WHERE control_implementation_id=?")
        .bind(id)
        .execute(pool)
        .await?;

    let result =
        crate::sql!("DELETE FROM control_implementations WHERE id=? AND organization_id=?")
            .bind(id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("control".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "control",
        Some(id),
        "delete",
        None,
        json!({"model_id": control.model_id, "control_id": control.control_id, "status": control.status}),
    )
    .await?;
    // Removing the last unsettled control can leave every remaining control behind a mitigate
    // risk settled; re-check those threats so the risk does not stay treatment_planned.
    reevaluate_mitigate_risks_for_threats(pool, ctx, &control.model_id, &threat_ids).await?;
    Ok(())
}

pub async fn delete_finding(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let _ = get_model_for(pool, ctx, &finding.model_id, Permission::ModelWrite).await?;

    // Remediation tasks are finding-backed, so they cannot outlive their finding.
    crate::sql!("DELETE FROM remediation_tasks WHERE organization_id=? AND finding_id=?")
        .bind(&ctx.organization_id)
        .bind(id)
        .execute(pool)
        .await?;

    let result = crate::sql!("DELETE FROM findings WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("finding".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "finding",
        Some(id),
        "delete",
        None,
        json!({"model_id": finding.model_id, "title": finding.title, "source": finding.source}),
    )
    .await?;
    Ok(())
}

pub async fn import_sarif_findings(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: ImportSarif,
) -> AppResult<SarifImportResult> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let content = body.content.trim();
    if content.is_empty() {
        return Err(AppError::Validation("SARIF content is required".into()));
    }
    let hits = crate::engines::sarif::parse_sarif(content).map_err(AppError::Validation)?;
    let elements: Vec<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, name FROM architecture_elements WHERE model_id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let existing: Vec<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT fingerprint FROM findings
         WHERE model_id=? AND organization_id=? AND fingerprint IS NOT NULL AND fingerprint != ''",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let mut seen: std::collections::HashSet<String> =
        existing.into_iter().map(|row| row.0).collect();
    let mut imported = Vec::new();
    let mut skipped = 0usize;
    let mut unmatched = 0usize;
    let ts = now();
    for hit in hits {
        if !seen.insert(hit.fingerprint.clone()) {
            skipped += 1;
            continue;
        }
        let element_id = crate::engines::sarif::match_element(&elements, &hit).map(str::to_string);
        if element_id.is_none() {
            unmatched += 1;
        }
        let element_name = element_id.as_ref().and_then(|id| {
            elements
                .iter()
                .find(|(row_id, _)| row_id == id)
                .map(|(_, name)| name.clone())
        });
        let finding_id = new_id();
        crate::sql!(
            "INSERT INTO findings (id, organization_id, model_id, threat_id, risk_id, title, status, severity, source, fingerprint, created_at, updated_at)
             VALUES (?, ?, ?, NULL, NULL, ?, 'open', ?, 'sarif', ?, ?, ?)",
        )
        .bind(&finding_id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&hit.title)
        .bind(&hit.severity)
        .bind(&hit.fingerprint)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
        let evidence_body = json!({
            "tool": hit.tool,
            "rule_id": hit.rule_id,
            "message": hit.message,
            "uri": hit.uri,
            "start_line": hit.start_line,
            "location_hint": hit.location_hint,
            "element_id": element_id,
            "element_name": element_name,
        });
        crate::sql!(
            "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, related_type, related_id, created_by, created_at)
             VALUES (?, ?, ?, 'json', ?, ?, 'finding', ?, ?, ?)",
        )
        .bind(new_id())
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(format!("SARIF {} {}", hit.tool, hit.rule_id))
        .bind(evidence_body.to_string())
        .bind(&finding_id)
        .bind(&ctx.user_id)
        .bind(&ts)
        .execute(pool)
        .await?;
        let finding = crate::sql_as!(
            Finding,
            "SELECT * FROM findings WHERE id=? AND organization_id=?"
        )
        .bind(&finding_id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await?;
        imported.push(finding);
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "finding",
        Some(model_id),
        "import",
        None,
        json!({
            "source": "sarif",
            "imported": imported.len(),
            "skipped": skipped,
            "unmatched": unmatched
        }),
    )
    .await?;
    Ok(SarifImportResult {
        imported: imported.len(),
        skipped,
        unmatched,
        findings: imported,
    })
}

/// Export the model's findings as a SARIF 2.1.0 log for a code-scanning pipeline.
///
/// Imported findings keep their original rule id, message, uri and line in the JSON evidence the
/// importer wrote, so the exported result set is the same one the importer hashed into
/// `findings.fingerprint`. Re-importing an export therefore dedupes instead of duplicating.
pub async fn export_findings_sarif(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Value> {
    let model = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let findings = list_findings(pool, ctx, model_id).await?;

    let provenance_rows: Vec<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT related_id, body FROM evidence
         WHERE organization_id=? AND model_id=? AND related_type='finding' AND kind='json'
           AND related_id IS NOT NULL",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    let mut provenance: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    for (related_id, body) in provenance_rows {
        if let Ok(value) = serde_json::from_str::<Value>(&body) {
            provenance.entry(related_id).or_insert(value);
        }
    }

    let text = |source: Option<&Value>, key: &str| {
        source
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let rows: Vec<engines::sarif::SarifExportFinding> = findings
        .into_iter()
        .map(|finding| {
            let source = provenance.get(&finding.id);
            engines::sarif::SarifExportFinding {
                rule_id: text(source, "rule_id"),
                message: text(source, "message"),
                tool: text(source, "tool"),
                uri: text(source, "uri"),
                start_line: source
                    .and_then(|value| value.get("start_line"))
                    .and_then(Value::as_i64),
                location_hint: text(source, "location_hint"),
                element_name: text(source, "element_name"),
                title: finding.title,
                severity: finding.severity,
                status: finding.status,
                source: finding.source,
                fingerprint: finding.fingerprint,
            }
        })
        .collect();

    let mut doc = engines::sarif::render_sarif(&rows, env!("CARGO_PKG_VERSION"));
    // Attribute the log to the model it came from without depending on the download filename.
    doc["runs"][0]["properties"] = json!({
        "modelId": model.id,
        "modelName": model.name,
        "organizationId": ctx.organization_id,
    });
    Ok(doc)
}

pub async fn list_evidence(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<Evidence>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_evidence(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateEvidence,
) -> AppResult<Evidence> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let title = body.title.trim();
    if title.is_empty() {
        return Err(AppError::Validation("evidence title is required".into()));
    }
    let kind = body.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "note" | "url" | "json" | "file" | "log") {
        return Err(AppError::Validation(
            "evidence kind must be note, url, json, file, or log".into(),
        ));
    }
    let (related_type, related_id) =
        normalize_evidence_relation(body.related_type.as_deref(), body.related_id.as_deref())?;
    if let (Some(related_type), Some(related_id)) = (&related_type, &related_id) {
        ensure_related_on_model(
            pool,
            &ctx.organization_id,
            model_id,
            related_type,
            related_id,
        )
        .await?;
    }
    let url = body
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if kind == "url" {
        let Some(ref href) = url else {
            return Err(AppError::Validation(
                "url evidence requires a url field".into(),
            ));
        };
        if !(href.starts_with("https://") || href.starts_with("http://")) {
            return Err(AppError::Validation(
                "evidence url must start with http:// or https://".into(),
            ));
        }
    }
    let storage_ref = body
        .storage_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if storage_ref
        .as_deref()
        .is_some_and(|r| r.contains("..") || r.starts_with('/') || r.contains('\\'))
    {
        return Err(AppError::Validation("invalid storage_ref".into()));
    }
    if kind == "file" && storage_ref.is_none() && url.is_none() {
        return Err(AppError::Validation(
            "file evidence requires storage_ref or url".into(),
        ));
    }
    let note_body = body
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if matches!(kind.as_str(), "note" | "json" | "log") && note_body.is_none() && url.is_none() {
        return Err(AppError::Validation(
            "evidence body is required for this kind".into(),
        ));
    }
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, url, storage_ref, related_type, related_id, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&kind)
    .bind(title)
    .bind(note_body)
    .bind(&url)
    .bind(&storage_ref)
    .bind(&related_type)
    .bind(&related_id)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "evidence",
        Some(&id),
        "create",
        None,
        json!({"kind": kind, "title": title, "related_type": related_type, "related_id": related_id}),
    )
    .await?;
    crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub struct UploadEvidenceMeta {
    pub title: String,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
}

const MAX_EVIDENCE_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

pub async fn upload_evidence_file(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    meta: UploadEvidenceMeta,
    filename: &str,
    content_type: Option<&str>,
    bytes: &[u8],
) -> AppResult<Evidence> {
    let _ = get_model_for(&state.pool, ctx, model_id, Permission::ModelWrite).await?;
    if bytes.is_empty() {
        return Err(AppError::Validation("uploaded file is empty".into()));
    }
    if bytes.len() > MAX_EVIDENCE_UPLOAD_BYTES {
        return Err(AppError::Validation(
            "uploaded file exceeds 2 MiB limit".into(),
        ));
    }
    let title = meta.title.trim();
    let title = if title.is_empty() {
        sanitize_upload_name(filename)
    } else {
        title.to_string()
    };
    if title.is_empty() {
        return Err(AppError::Validation("evidence title is required".into()));
    }
    let (related_type, related_id) =
        normalize_evidence_relation(meta.related_type.as_deref(), meta.related_id.as_deref())?;
    if let (Some(related_type), Some(related_id)) = (&related_type, &related_id) {
        ensure_related_on_model(
            &state.pool,
            &ctx.organization_id,
            model_id,
            related_type,
            related_id,
        )
        .await?;
    }
    let evidence_id = new_id();
    let object_id = new_id();
    let safe_name = sanitize_upload_name(filename);
    let relative = format!(
        "{}/{}/{}_{}",
        ctx.organization_id, model_id, evidence_id, safe_name
    );
    state.storage.put(&relative, bytes)?;
    let checksum = hex::encode(Sha256::digest(bytes));
    let ts = now();
    let ctype = content_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream");
    crate::sql!(
        "INSERT INTO storage_objects (id, organization_id, path, content_type, size_bytes, checksum, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&object_id)
    .bind(&ctx.organization_id)
    .bind(&relative)
    .bind(ctype)
    .bind(bytes.len() as i64)
    .bind(&checksum)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    crate::sql!(
        "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, url, storage_ref, related_type, related_id, created_by, created_at)
         VALUES (?, ?, ?, 'file', ?, ?, NULL, ?, ?, ?, ?, ?)",
    )
    .bind(&evidence_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&title)
    .bind(json!({"filename": safe_name, "content_type": ctype, "size_bytes": bytes.len()}).to_string())
    .bind(&relative)
    .bind(&related_type)
    .bind(&related_id)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "evidence",
        Some(&evidence_id),
        "upload",
        None,
        json!({"title": title, "storage_ref": relative, "size_bytes": bytes.len()}),
    )
    .await?;
    crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE id=? AND organization_id=?"
    )
    .bind(evidence_id)
    .bind(&ctx.organization_id)
    .fetch_one(&state.pool)
    .await
    .map_err(AppError::from)
}

/// Remove an evidence record, its file bytes when it has any, and the matching storage row.
///
/// Evidence is what makes a security conclusion defensible, so a removal is refused while the row
/// is the last thing backing a passed verification on a control whose catalog demands evidence.
/// Otherwise the verification would keep claiming `pass` with nothing behind it.
pub async fn delete_evidence(state: &AppState, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let row = crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("evidence".into()))?;
    let _ = get_model_for(&state.pool, ctx, &row.model_id, Permission::ModelWrite).await?;

    if row.related_type.as_deref() == Some("control") {
        if let Some(control_id) = row.related_id.as_deref() {
            let control = crate::sql_as!(
                ControlImplementation,
                "SELECT * FROM control_implementations WHERE id=? AND organization_id=?",
            )
            .bind(control_id)
            .bind(&ctx.organization_id)
            .fetch_optional(&state.pool)
            .await?;
            if let Some(control) = control {
                let required: Option<String> = crate::sql_scalar!(
                    "SELECT evidence_requirements FROM controls
                     WHERE control_id=? AND (organization_id IS NULL OR organization_id=?)
                     ORDER BY organization_id IS NULL
                     LIMIT 1",
                )
                .bind(&control.control_id)
                .bind(&ctx.organization_id)
                .fetch_optional(&state.pool)
                .await?;
                let requires_evidence = required
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|text| !text.is_empty());
                if requires_evidence {
                    let passed: i64 = crate::sql_scalar!(
                        "SELECT COUNT(*) FROM verifications
                         WHERE organization_id=? AND implementation_id=? AND result='pass'",
                    )
                    .bind(&ctx.organization_id)
                    .bind(control_id)
                    .fetch_one(&state.pool)
                    .await?;
                    let linked: i64 = crate::sql_scalar!(
                        "SELECT COUNT(*) FROM evidence
                         WHERE organization_id=? AND related_type='control' AND related_id=?",
                    )
                    .bind(&ctx.organization_id)
                    .bind(control_id)
                    .fetch_one(&state.pool)
                    .await?;
                    if passed > 0 && linked <= 1 {
                        return Err(AppError::Conflict(format!(
                            "this is the last evidence behind the passed verification of control `{}`; \
                             link another evidence record or record a new verification first",
                            control.control_id
                        )));
                    }
                }
            }
        }
    }

    let result = crate::sql!("DELETE FROM evidence WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(&state.pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("evidence".into()));
    }
    // File bytes live outside the row, so they are removed explicitly to avoid an orphan.
    if let Some(storage_ref) = row.storage_ref.as_deref() {
        crate::sql!("DELETE FROM storage_objects WHERE organization_id=? AND path=?")
            .bind(&ctx.organization_id)
            .bind(storage_ref)
            .execute(&state.pool)
            .await?;
        state.storage.delete(storage_ref)?;
    }
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "evidence",
        Some(id),
        "delete",
        None,
        json!({"model_id": row.model_id, "title": row.title, "kind": row.kind}),
    )
    .await?;
    Ok(())
}

pub async fn evidence_file_bytes(
    state: &AppState,
    ctx: &TenantCtx,
    evidence_id: &str,
) -> AppResult<(String, String, Vec<u8>)> {
    let row = crate::sql_as!(
        Evidence,
        "SELECT * FROM evidence WHERE id=? AND organization_id=?"
    )
    .bind(evidence_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("evidence".into()))?;
    let _ = get_model(&state.pool, ctx, &row.model_id).await?;
    let storage_ref = row
        .storage_ref
        .as_deref()
        .ok_or_else(|| AppError::NotFound("evidence file".into()))?;
    let bytes = state.storage.get(storage_ref)?;
    let filename = row
        .body
        .as_deref()
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .and_then(|v| v.get("filename")?.as_str().map(str::to_string))
        .unwrap_or_else(|| "attachment.bin".into());
    let content_type = sqlx::query_scalar::<_, Option<String>>(
        "SELECT content_type FROM storage_objects WHERE organization_id=? AND path=?",
    )
    .bind(&ctx.organization_id)
    .bind(storage_ref)
    .fetch_optional(&state.pool)
    .await?
    .flatten()
    .unwrap_or_else(|| "application/octet-stream".into());
    Ok((filename, content_type, bytes))
}

fn sanitize_upload_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    let trimmed = base.trim_matches('.').trim_matches('_');
    if trimmed.is_empty() {
        "upload.bin".into()
    } else {
        trimmed.chars().take(120).collect()
    }
}

async fn ensure_related_on_model(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
    related_type: &str,
    related_id: &str,
) -> AppResult<()> {
    let sql = match related_type {
        "threat" => "SELECT id FROM threats WHERE id=? AND organization_id=? AND model_id=?",
        "risk" => "SELECT id FROM risks WHERE id=? AND organization_id=? AND model_id=?",
        "control" => {
            "SELECT id FROM control_implementations WHERE id=? AND organization_id=? AND model_id=?"
        }
        "finding" => "SELECT id FROM findings WHERE id=? AND organization_id=? AND model_id=?",
        "candidate" => {
            "SELECT id FROM threat_candidates WHERE id=? AND organization_id=? AND model_id=?"
        }
        "scenario" => {
            "SELECT s.id FROM threat_scenarios s
             JOIN threats t ON t.id = s.threat_id AND t.organization_id = s.organization_id
             WHERE s.id=? AND s.organization_id=? AND t.model_id=?"
        }
        "remediation" => {
            "SELECT r.id FROM remediation_tasks r
             JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
             WHERE r.id=? AND r.organization_id=? AND f.model_id=?"
        }
        "requirement" => {
            "SELECT id FROM security_requirements WHERE id=? AND organization_id=? AND model_id=?"
        }
        _ => {
            return Err(AppError::Validation(
                "related_type must be threat, scenario, risk, control, finding, candidate, remediation, or requirement"
                    .into(),
            ));
        }
    };
    let found: Option<String> = crate::sql_scalar!(sql)
        .bind(related_id)
        .bind(organization_id)
        .bind(model_id)
        .fetch_optional(pool)
        .await?;
    if found.is_none() {
        return Err(AppError::Validation(format!(
            "{related_type} is not on this threat model"
        )));
    }
    Ok(())
}

fn normalize_evidence_relation(
    related_type: Option<&str>,
    related_id: Option<&str>,
) -> AppResult<(Option<String>, Option<String>)> {
    let related_type = related_type.map(str::trim).filter(|s| !s.is_empty());
    let related_id = related_id.map(str::trim).filter(|s| !s.is_empty());
    match (related_type, related_id) {
        (None, None) => Ok((None, None)),
        (Some(value), Some(id)) => {
            if !matches!(
                value,
                "threat"
                    | "scenario"
                    | "risk"
                    | "control"
                    | "finding"
                    | "candidate"
                    | "remediation"
                    | "requirement"
            ) {
                return Err(AppError::Validation(
                    "related_type must be threat, scenario, risk, control, finding, candidate, remediation, or requirement"
                        .into(),
                ));
            }
            Ok((Some(value.to_string()), Some(id.to_string())))
        }
        _ => Err(AppError::Validation(
            "related_type and related_id must be provided together".into(),
        )),
    }
}

pub async fn list_assets(pool: &DbPool, ctx: &TenantCtx, model_id: &str) -> AppResult<Vec<Asset>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_asset(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateAsset,
) -> AppResult<Asset> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("asset name is required".into()));
    }
    let id = new_id();
    let ts = now();
    check_asset_fields(
        body.asset_class.as_deref(),
        body.confidentiality.as_deref(),
        body.integrity.as_deref(),
        body.availability.as_deref(),
    )?;
    crate::sql!(
        "INSERT INTO assets (id, organization_id, model_id, name, description, classification, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(name)
    .bind(&body.description)
    .bind(&body.classification)
    .bind(&body.asset_class)
    .bind(&body.confidentiality)
    .bind(&body.integrity)
    .bind(&body.availability)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_asset(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchAsset,
) -> AppResult<Asset> {
    let current = crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("asset".into()))?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;

    let mut props: serde_json::Map<String, Value> =
        serde_json::from_str(&current.properties_json).unwrap_or_default();
    if let Some(element_ids) = body.element_ids {
        let mut unique = Vec::new();
        for element_id in element_ids {
            let trimmed = element_id.trim();
            if trimmed.is_empty() || unique.iter().any(|id: &String| id == trimmed) {
                continue;
            }
            let exists: Option<String> = crate::sql_scalar!(
                "SELECT id FROM architecture_elements WHERE id=? AND model_id=? AND organization_id=?",
            )
            .bind(trimmed)
            .bind(&current.model_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
            if exists.is_none() {
                return Err(AppError::Validation(format!(
                    "element `{trimmed}` is not on this threat model architecture"
                )));
            }
            unique.push(trimmed.to_string());
        }
        props.insert("element_ids".into(), json!(unique));
    }

    let description = body.description.or(current.description);
    let classification = body.classification.or(current.classification);
    let asset_class = body.asset_class.or(current.asset_class);
    let confidentiality = body.confidentiality.or(current.confidentiality);
    let integrity = body.integrity.or(current.integrity);
    let availability = body.availability.or(current.availability);
    check_asset_fields(
        asset_class.as_deref(),
        confidentiality.as_deref(),
        integrity.as_deref(),
        availability.as_deref(),
    )?;
    let properties_json = serde_json::to_string(&Value::Object(props))?;
    crate::sql!(
        "UPDATE assets SET description=?, classification=?, asset_class=?, confidentiality=?, integrity=?, availability=?, properties_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(description)
    .bind(classification)
    .bind(asset_class)
    .bind(confidentiality)
    .bind(integrity)
    .bind(availability)
    .bind(properties_json)
    .bind(now())
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn delete_asset(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let asset = crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("asset".into()))?;
    let _ = get_model_for(pool, ctx, &asset.model_id, Permission::ModelWrite).await?;
    let result = crate::sql!("DELETE FROM assets WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("asset".into()));
    }
    Ok(())
}

pub async fn list_data_objects(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<DataObject>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(DataObject,
        "SELECT * FROM data_objects WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_data_object(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateDataObject,
) -> AppResult<DataObject> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("data object name is required".into()));
    }
    let id = new_id();
    let ts = now();
    check_asset_fields(
        body.asset_class.as_deref(),
        body.confidentiality.as_deref(),
        body.integrity.as_deref(),
        body.availability.as_deref(),
    )?;
    crate::sql!(
        "INSERT INTO data_objects (id, organization_id, model_id, name, classification, sensitivity, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(name)
    .bind(&body.classification)
    .bind(&body.sensitivity)
    .bind(&body.asset_class)
    .bind(&body.confidentiality)
    .bind(&body.integrity)
    .bind(&body.availability)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_data_object(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    body: PatchDataObject,
) -> AppResult<DataObject> {
    let current = crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("data object".into()))?;
    let _ = get_model_for(pool, ctx, &current.model_id, Permission::ModelWrite).await?;

    let mut props: serde_json::Map<String, Value> =
        serde_json::from_str(&current.properties_json).unwrap_or_default();
    if let Some(element_ids) = body.element_ids {
        let mut unique = Vec::new();
        for element_id in element_ids {
            let trimmed = element_id.trim();
            if trimmed.is_empty() || unique.iter().any(|id: &String| id == trimmed) {
                continue;
            }
            let exists: Option<String> = crate::sql_scalar!(
                "SELECT id FROM architecture_elements WHERE id=? AND model_id=? AND organization_id=?",
            )
            .bind(trimmed)
            .bind(&current.model_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
            if exists.is_none() {
                return Err(AppError::Validation(format!(
                    "element `{trimmed}` is not on this threat model architecture"
                )));
            }
            unique.push(trimmed.to_string());
        }
        props.insert("element_ids".into(), json!(unique));
    }

    let classification = body.classification.or(current.classification);
    let sensitivity = body.sensitivity.or(current.sensitivity);
    let asset_class = body.asset_class.or(current.asset_class);
    let confidentiality = body.confidentiality.or(current.confidentiality);
    let integrity = body.integrity.or(current.integrity);
    let availability = body.availability.or(current.availability);
    check_asset_fields(
        asset_class.as_deref(),
        confidentiality.as_deref(),
        integrity.as_deref(),
        availability.as_deref(),
    )?;
    let properties_json = serde_json::to_string(&Value::Object(props))?;
    crate::sql!(
        "UPDATE data_objects SET classification=?, sensitivity=?, asset_class=?, confidentiality=?, integrity=?, availability=?, properties_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(classification)
    .bind(sensitivity)
    .bind(asset_class)
    .bind(confidentiality)
    .bind(integrity)
    .bind(availability)
    .bind(properties_json)
    .bind(now())
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn delete_data_object(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let data = crate::sql_as!(
        DataObject,
        "SELECT * FROM data_objects WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("data object".into()))?;
    let _ = get_model_for(pool, ctx, &data.model_id, Permission::ModelWrite).await?;
    let result = crate::sql!("DELETE FROM data_objects WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("data object".into()));
    }
    Ok(())
}

async fn report_verifications(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<report_engine::ReportVerification>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        implementation_id: String,
        result: String,
        notes: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT v.implementation_id, v.result, v.notes
         FROM verifications v
         JOIN control_implementations c
           ON c.id = v.implementation_id AND c.organization_id = v.organization_id
         WHERE v.organization_id=? AND c.model_id=?
         ORDER BY v.created_at DESC",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| report_engine::ReportVerification {
            implementation_id: row.implementation_id,
            result: row.result,
            notes: row.notes,
        })
        .collect())
}

async fn report_exceptions(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<report_engine::ReportException>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        rule_id: String,
        reason: String,
        expires_at: Option<String>,
    }
    let ts = now();
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(&format!(
            "SELECT rule_id, reason, expires_at FROM rule_exceptions
         WHERE organization_id=? AND model_id=?
           AND {ACTIVE_EXCEPTION_SQL}
         ORDER BY created_at DESC"
        ))
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&ts[..10])
    .bind(&ts)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| report_engine::ReportException {
            rule_id: row.rule_id,
            reason: row.reason,
            expires_at: row.expires_at,
        })
        .collect())
}

async fn report_references(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<report_engine::ReportReference>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        title: Option<String>,
        url: Option<String>,
        related_type: String,
    }
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT title, url, related_type FROM references_table
         WHERE organization_id=? AND model_id=?
         ORDER BY created_at DESC",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let title = row.title.unwrap_or_default();
            let url = row.url.unwrap_or_default();
            if title.is_empty() || url.is_empty() {
                return None;
            }
            Some(report_engine::ReportReference {
                title,
                url,
                related_type: row.related_type,
            })
        })
        .collect())
}

async fn report_comments(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<report_engine::ReportComment>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        author: String,
        body: String,
        related_type: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        crate::db::translate(
            "SELECT u.display_name AS author, c.body, c.related_type
         FROM model_comments c
         JOIN users u ON u.id = c.author_id
         WHERE c.organization_id=? AND c.model_id=?
         ORDER BY c.created_at",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|row| !row.body.trim().is_empty())
        .map(|row| report_engine::ReportComment {
            author: row.author,
            body: row.body,
            related_type: row.related_type,
        })
        .collect())
}

pub async fn generate_report(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    req: &CreateReport,
) -> AppResult<Report> {
    let _ = get_model_for(&state.pool, ctx, model_id, Permission::ReportGenerate).await?;
    let kind = req.kind.trim();
    if kind.is_empty() {
        return Err(AppError::Validation("report kind is required".into()));
    }
    let format = report_engine::ReportFormat::parse(req.format.as_deref())?;
    let canonical = canonical_for_model(&state.pool, ctx, model_id).await?;
    let threats = list_threats(&state.pool, ctx, model_id).await?;
    // The report renders the risk rows themselves; the API's band label travels only on reads.
    let risk_views = list_risks(&state.pool, ctx, model_id).await?;
    let risks: Vec<Risk> = risk_views.into_iter().map(|view| view.risk).collect();
    let controls = list_controls(&state.pool, ctx, model_id).await?;
    let findings = list_findings(&state.pool, ctx, model_id).await?;
    let evidence = list_evidence(&state.pool, ctx, model_id).await?;
    let remediations = v1::list_remediation(&state.pool, ctx, model_id).await?;
    let candidates = list_candidates(&state.pool, ctx, model_id).await?;
    let scenarios = list_scenarios_for_model(&state.pool, ctx, model_id).await?;
    let requirements = list_security_requirements(&state.pool, ctx, model_id).await?;
    let analysis = list_analysis_runs(&state.pool, ctx, model_id)
        .await?
        .into_iter()
        .next();
    let analysis_id = analysis.as_ref().map(|a| a.id.as_str());
    let rule_pack_version = analysis
        .as_ref()
        .and_then(|a| a.rule_pack_version.as_deref())
        .unwrap_or("n/a");
    // The Analysis section names the risk model that applies to the report: the organization's
    // current default, whose ladder bands the risks listed below and decides the release gate.
    // The label the latest analysis run recorded is the default at the time of that run; once
    // the organization changes its default, that label names a model that no longer applies,
    // and the export of the same model carries the current default label, so the file
    // technical report and the stored technical report would disagree.
    let risk_model_version =
        v1::default_risk_model_version(&state.pool, &ctx.organization_id).await?;
    let override_body =
        v1::load_report_template_body(&state.pool, &ctx.organization_id, kind, format).await?;
    let catalog_rows = v1::list_control_catalog(&state.pool, ctx).await?;
    let catalog: Vec<(String, String)> = catalog_rows
        .into_iter()
        .filter_map(|row| {
            let id = row.get("control_id")?.as_str()?.to_string();
            let required = row
                .get("evidence_requirements")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_string();
            Some((id, required))
        })
        .collect();
    let verifications = report_verifications(&state.pool, ctx, model_id).await?;
    let exceptions = report_exceptions(&state.pool, ctx, model_id).await?;
    let references = report_references(&state.pool, ctx, model_id).await?;
    let comments = report_comments(&state.pool, ctx, model_id).await?;
    // The report renders the same decision the release gate answers with, under the model's own
    // policy, so the posture sentence and the gate cannot disagree.
    let policy = model_gate_policy(&state.pool, ctx, model_id).await?;
    let gate = gate_decision(&state.pool, ctx, model_id, &policy).await?;
    let body = match kind {
        "executive" => report_engine::render_executive(
            &canonical,
            &threats,
            &risks,
            &controls,
            &candidates,
            &evidence,
            &findings,
            &remediations,
            analysis_id,
            rule_pack_version,
            format,
            override_body.as_deref(),
            Some(&gate),
            // Top risks are labelled with the band the active risk model gives them, the band
            // the gate decision above judged them by.
            Some(&v1::default_risk_def(&state.pool, &ctx.organization_id).await?),
        )?,
        "technical" => report_engine::render_technical(
            &canonical,
            &threats,
            &risks,
            &controls,
            &findings,
            &evidence,
            &remediations,
            &candidates,
            analysis_id,
            rule_pack_version,
            &risk_model_version,
            format,
            override_body.as_deref(),
            &catalog,
            &verifications,
            &scenarios,
            &exceptions,
            &references,
            &comments,
            &requirements,
        )?,
        other => {
            return Err(AppError::Validation(format!(
                "unsupported report kind: {other}"
            )));
        }
    };
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO reports (id, organization_id, model_id, kind, status, analysis_run_id, format, body, created_by, created_at)
         VALUES (?, ?, ?, ?, 'succeeded', ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(kind)
    .bind(analysis.as_ref().map(|a| a.id.clone()))
    .bind(format.as_str())
    .bind(&body)
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "report",
        Some(&id),
        "generate",
        None,
        json!({"kind": kind, "format": format.as_str()}),
    )
    .await?;
    get_report(&state.pool, ctx, &id).await
}

pub async fn get_report(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<Report> {
    let report = crate::sql_as!(
        Report,
        "SELECT * FROM reports WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("report".into()))?;
    let _ = get_model(pool, ctx, &report.model_id).await?;
    Ok(report)
}

/// Render a stored report to PDF, returning `(filename, bytes)`.
///
/// The stored body is the report source. HTML and Markdown reports are flattened to the same block
/// structure, so either format renders; reading a report is `model.read`, so is downloading one.
pub async fn render_report_pdf(
    pool: &DbPool,
    ctx: &TenantCtx,
    report_id: &str,
) -> AppResult<(String, Vec<u8>)> {
    let report = get_report(pool, ctx, report_id).await?;
    let model = get_model(pool, ctx, &report.model_id).await?;
    let body = report
        .body
        .as_deref()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| AppError::Validation("report has no body to render".into()))?;

    let blocks = if report.format.trim().eq_ignore_ascii_case("html") {
        engines::pdf::blocks_from_html(body)
    } else {
        engines::pdf::blocks_from_markdown(body)
    };
    let title = match report.kind.trim() {
        "executive" => "Executive Security Report",
        "technical" => "Technical Threat Model Report",
        other => other,
    };
    let bytes = engines::pdf::render_blocks(&blocks, title, &model.name);
    let filename = format!(
        "{}-{}",
        engines::diagram::filename(&report.kind, "pdf"),
        engines::diagram::filename(&model.name, "pdf")
    );
    Ok((filename, bytes))
}

pub async fn export_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    format: &str,
) -> AppResult<(String, &'static str)> {
    let model = canonical_for_model(pool, ctx, model_id).await?;
    crate::engines::import::render_export(&model, format).map_err(AppError::Validation)
}

pub async fn export_diagram(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    format: &str,
) -> AppResult<(String, &'static str, Vec<u8>)> {
    let model = canonical_for_model(pool, ctx, model_id).await?;
    match format {
        "png" => {
            let svg = engines::diagram::render_svg(&model);
            let png = engines::diagram::render_png(&svg)?;
            Ok((
                engines::diagram::filename(&model.name, "png"),
                "image/png",
                png,
            ))
        }
        "svg" | "" => {
            let svg = engines::diagram::render_svg(&model);
            Ok((
                engines::diagram::filename(&model.name, "svg"),
                "image/svg+xml",
                svg.into_bytes(),
            ))
        }
        other => Err(AppError::Validation(format!(
            "unsupported diagram format: {other}"
        ))),
    }
}

/// Writes a release policy carried by an imported file or a restored snapshot. An explicit
/// null puts the platform defaults back; the caller only calls this when the field is present.
async fn apply_imported_gate_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    policy: Option<&gate_engine::GatePolicy>,
) -> AppResult<()> {
    if let Some(policy) = policy {
        policy.validate().map_err(AppError::Validation)?;
    }
    let ts = now();
    match policy {
        Some(policy) => {
            crate::sql!(
                "UPDATE threat_models SET gate_policy_json=?, gate_policy_updated_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(serde_json::to_string(policy)?)
            .bind(&ts)
            .bind(&ts)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
        None => {
            crate::sql!(
                "UPDATE threat_models SET gate_policy_json=NULL, gate_policy_updated_at=?, updated_at=? WHERE id=? AND organization_id=?",
            )
            .bind(&ts)
            .bind(&ts)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

async fn apply_imported_analysis_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    policy: &AnalysisPolicy,
) -> AppResult<()> {
    if let Some(hours) = policy.schedule_hours {
        if !(1..=168).contains(&hours) {
            return Err(AppError::Validation(
                "schedule_hours must be between 1 and 168".into(),
            ));
        }
    }
    let json = policy
        .to_json()
        .map_err(|err| AppError::Internal(err.to_string()))?;
    crate::sql!(
        "UPDATE threat_models SET analysis_policy_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&json)
    .bind(now())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    cancel_scheduled_analysis(pool, &ctx.organization_id, model_id).await?;
    if let Some(hours) = policy.schedule_hours {
        let available = (chrono::Utc::now() + chrono::Duration::hours(hours))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        enqueue_triggered_analysis(
            pool,
            ctx,
            model_id,
            false,
            "scheduled",
            Some(available.as_str()),
        )
        .await?;
    }
    Ok(())
}

async fn apply_imported_profile(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    name: Option<String>,
) -> AppResult<()> {
    let profile = modeling_profile(name)?;
    crate::sql!(
        "UPDATE threat_models SET profile=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(&profile)
    .bind(now())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    Ok(())
}

fn imported_text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn imported_properties(value: &Value) -> Value {
    let mut properties = value
        .get("properties")
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if let Some(element_ids) = value.get("element_ids") {
        if let Some(object) = properties.as_object_mut() {
            object.insert("element_ids".into(), element_ids.clone());
        }
    }
    properties
}

async fn apply_imported_inventory(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    assets: &[Value],
    data: &[Value],
) -> AppResult<()> {
    crate::sql!("DELETE FROM assets WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM data_objects WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    let ts = now();
    for value in assets {
        let name = imported_text(value, "name")
            .ok_or_else(|| AppError::Validation("imported asset name is required".into()))?;
        let source_id = imported_text(value, "id").unwrap_or_default();
        let id = if source_id.is_empty() {
            new_id()
        } else {
            reuse_or_fresh_id(pool, "assets", &source_id).await?
        };
        let properties = imported_properties(value);
        crate::sql!(
            "INSERT INTO assets (id, organization_id, model_id, name, description, classification, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(name)
        .bind(imported_text(value, "description"))
        .bind(imported_text(value, "classification"))
        .bind(imported_text(value, "asset_class"))
        .bind(imported_text(value, "confidentiality"))
        .bind(imported_text(value, "integrity"))
        .bind(imported_text(value, "availability"))
        .bind(properties.to_string())
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for value in data {
        let name = imported_text(value, "name")
            .ok_or_else(|| AppError::Validation("imported data object name is required".into()))?;
        let source_id = imported_text(value, "id").unwrap_or_default();
        let id = if source_id.is_empty() {
            new_id()
        } else {
            reuse_or_fresh_id(pool, "data_objects", &source_id).await?
        };
        let properties = imported_properties(value);
        crate::sql!(
            "INSERT INTO data_objects (id, organization_id, model_id, name, classification, sensitivity, asset_class, confidentiality, integrity, availability, properties_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(name)
        .bind(imported_text(value, "classification"))
        .bind(imported_text(value, "sensitivity"))
        .bind(imported_text(value, "asset_class"))
        .bind(imported_text(value, "confidentiality"))
        .bind(imported_text(value, "integrity"))
        .bind(imported_text(value, "availability"))
        .bind(properties.to_string())
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Merge SBOM draft assets into an existing model without deleting inventory or architecture.
///
/// Matching key: properties.source + bom_ref/spdx_id. Matched rows keep classification, CIA,
/// and element_ids. Unmatched draft components are inserted; id collisions with unrelated
/// rows mint a fresh id. Components previously imported but absent from this SBOM are kept.
async fn apply_sbom_inventory_merge(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    assets: &[Value],
) -> AppResult<()> {
    let existing = crate::sql_as!(
        Asset,
        "SELECT * FROM assets WHERE model_id=? AND organization_id=? ORDER BY created_at",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;

    let inventory: Vec<Value> = existing
        .iter()
        .map(|asset| {
            let props: Value =
                serde_json::from_str(&asset.properties_json).unwrap_or_else(|_| json!({}));
            json!({ "id": asset.id, "name": asset.name, "properties": props })
        })
        .collect();
    let mut matcher = engines::sbom::SbomMatcher::new(&inventory);
    let mut stored = existing;

    let ts = now();
    for value in assets {
        let name = imported_text(value, "name")
            .ok_or_else(|| AppError::Validation("imported asset name is required".into()))?;
        let Some(key) = engines::sbom::sbom_component_key(value) else {
            // No SBOM identity — insert as a new row with collision-safe id.
            let source_id = imported_text(value, "id").unwrap_or_default();
            let id = if source_id.is_empty() {
                new_id()
            } else {
                reuse_or_fresh_id(pool, "assets", &source_id).await?
            };
            let properties = imported_properties(value);
            crate::sql!(
                "INSERT INTO assets (id, organization_id, model_id, name, description, classification, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&ctx.organization_id)
            .bind(model_id)
            .bind(name)
            .bind(imported_text(value, "description"))
            .bind(imported_text(value, "classification"))
            .bind(imported_text(value, "asset_class"))
            .bind(imported_text(value, "confidentiality"))
            .bind(imported_text(value, "integrity"))
            .bind(imported_text(value, "availability"))
            .bind(properties.to_string())
            .bind(&ts)
            .bind(&ts)
            .execute(pool)
            .await?;
            continue;
        };

        if let Some(idx) = matcher.find(value, &key, assets) {
            let mut current = stored[idx].clone();
            let existing_props: Value =
                serde_json::from_str(&current.properties_json).unwrap_or_else(|_| json!({}));
            let mut properties = if existing_props.is_object() {
                existing_props.clone()
            } else {
                json!({})
            };
            if let (Some(combined), Value::Object(incoming)) =
                (properties.as_object_mut(), imported_properties(value))
            {
                combined.extend(incoming);
            }
            if let Some(ids) = existing_props.get("element_ids") {
                if let Some(map) = properties.as_object_mut() {
                    map.insert("element_ids".into(), ids.clone());
                }
            }
            let classification = current
                .classification
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| imported_text(value, "classification"));
            let asset_class = current
                .asset_class
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| imported_text(value, "asset_class"));
            let confidentiality = current
                .confidentiality
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| imported_text(value, "confidentiality"));
            let integrity = current
                .integrity
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| imported_text(value, "integrity"));
            let availability = current
                .availability
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| imported_text(value, "availability"));
            crate::sql!(
                "UPDATE assets SET name=?, description=?, classification=?, asset_class=?, confidentiality=?, integrity=?, availability=?, properties_json=?, updated_at=? WHERE id=? AND organization_id=? AND model_id=?",
            )
            .bind(&name)
            .bind(imported_text(value, "description"))
            .bind(&classification)
            .bind(&asset_class)
            .bind(&confidentiality)
            .bind(&integrity)
            .bind(&availability)
            .bind(properties.to_string())
            .bind(&ts)
            .bind(&current.id)
            .bind(&ctx.organization_id)
            .bind(model_id)
            .execute(pool)
            .await?;
            current.name = name;
            current.description = imported_text(value, "description");
            current.classification = classification;
            current.asset_class = asset_class;
            current.confidentiality = confidentiality;
            current.integrity = integrity;
            current.availability = availability;
            current.properties_json = properties.to_string();
            stored[idx] = current;
            matcher.record(key, idx);
        } else {
            let source_id = imported_text(value, "id").unwrap_or_default();
            // If the draft id collides with an unrelated existing record, mint a fresh id
            // instead of overwriting that row.
            let id = if source_id.is_empty() {
                new_id()
            } else {
                reuse_or_fresh_id(pool, "assets", &source_id).await?
            };
            let properties = imported_properties(value);
            crate::sql!(
                "INSERT INTO assets (id, organization_id, model_id, name, description, classification, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&ctx.organization_id)
            .bind(model_id)
            .bind(name)
            .bind(imported_text(value, "description"))
            .bind(imported_text(value, "classification"))
            .bind(imported_text(value, "asset_class"))
            .bind(imported_text(value, "confidentiality"))
            .bind(imported_text(value, "integrity"))
            .bind(imported_text(value, "availability"))
            .bind(properties.to_string())
            .bind(&ts)
            .bind(&ts)
            .execute(pool)
            .await?;
            let inserted = crate::sql_as!(
                Asset,
                "SELECT * FROM assets WHERE id=? AND organization_id=? AND model_id=?"
            )
            .bind(&id)
            .bind(&ctx.organization_id)
            .bind(model_id)
            .fetch_one(pool)
            .await?;
            matcher.record(key, stored.len());
            stored.push(inserted);
        }
    }
    Ok(())
}

async fn apply_imported_identity(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    parsed: &CanonicalModel,
) -> AppResult<()> {
    let name = parsed.name.trim();
    if name.is_empty() {
        return Err(AppError::Validation(
            "imported model name is required".into(),
        ));
    }
    let tags = serde_json::to_string(&parsed.tags)?;
    crate::sql!(
        "UPDATE threat_models SET name=?, description=?, environment=?, tags_json=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(name)
    .bind(&parsed.description)
    .bind(&parsed.environment)
    .bind(tags)
    .bind(now())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    Ok(())
}

fn lifecycle_status(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "draft" => Ok("draft"),
        "in_review" => Ok("in_review"),
        "approved" => Ok("approved"),
        "published" => Ok("published"),
        "archived" => Ok("archived"),
        _ => Err(AppError::Validation(
            "imported model status must be draft, in_review, approved, published, or archived"
                .into(),
        )),
    }
}

/// Evaluates the release gate against the canonical content a snapshot restore is about to
/// write, before any database mutation runs. Uses the snapshot's `gate_policy` when present
/// (with explicit `null` restoring platform defaults) or the model's stored effective policy
/// when omitted, and scores risks against the organization's current default risk model —
/// matching what `transition_model` enforces on publish.
async fn validate_published_restore_gate(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    parsed: &CanonicalModel,
) -> AppResult<()> {
    let policy = match parsed.gate_policy.as_ref() {
        Some(Some(policy)) => {
            policy.validate().map_err(AppError::Validation)?;
            policy.clone()
        }
        Some(None) => gate_engine::GatePolicy::default(),
        None => model_gate_policy(pool, ctx, model_id).await?,
    };
    let decision = match parsed.security.as_ref() {
        Some(security) => {
            let def = v1::default_risk_def(pool, &ctx.organization_id).await?;
            let mut risks = Vec::with_capacity(security.risks.len());
            for risk in &security.risks {
                let status = normalized_imported_risk_status(&risk.status)?;
                let import_def = match risk
                    .calculated_breakdown
                    .as_ref()
                    .map(|breakdown| breakdown.method())
                {
                    Some(method) if method == def.method => def.clone(),
                    Some(method) => risk_engine::RiskModelDef::for_method(method),
                    None => def.clone(),
                };
                let Some(calculated_breakdown) = risk.calculated_breakdown.as_ref() else {
                    return Err(AppError::Validation(format!(
                        "imported risk {}: calculated_breakdown is required",
                        risk.id
                    )));
                };
                let calculated =
                    risk_engine::score(&import_def, calculated_breakdown).map_err(|error| {
                        AppError::Validation(format!("imported risk {}: {error}", risk.id))
                    })?;
                let override_scored = match &risk.override_breakdown {
                    Some(breakdown) => {
                        Some(risk_engine::score(&import_def, breakdown).map_err(|error| {
                            AppError::Validation(format!(
                                "imported risk {} override: {error}",
                                risk.id
                            ))
                        })?)
                    }
                    None => None,
                };
                let final_score = override_scored
                    .as_ref()
                    .map_or(calculated.score, |scored| scored.score);
                risks.push(gate_engine::GateRisk {
                    id: risk.id.clone(),
                    title: risk.title.clone(),
                    status,
                    final_score,
                    level: risk_engine::risk_level(&def, final_score),
                    accept_expires_at: parsed.latest_accept_expires_at(&risk.id),
                });
            }
            let findings: Vec<gate_engine::GateFinding> = match security.findings.as_ref() {
                Some(rows) => rows
                    .iter()
                    .map(|finding| gate_engine::GateFinding {
                        id: finding.id.clone(),
                        title: finding.title.clone(),
                        status: finding.status.clone(),
                        severity: finding.severity.clone(),
                    })
                    .collect(),
                None => crate::sql_as!(
                    Finding,
                    "SELECT * FROM findings WHERE model_id=? AND organization_id=? ORDER BY created_at",
                )
                .bind(model_id)
                .bind(&ctx.organization_id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|finding| gate_engine::GateFinding {
                    id: finding.id,
                    title: finding.title,
                    status: finding.status,
                    severity: finding.severity,
                })
                .collect(),
            };
            let controls: Vec<gate_engine::GateControl> = security
                .controls
                .iter()
                .map(|control| gate_engine::GateControl {
                    id: control.id.clone(),
                    control_id: control.control_id.clone(),
                    status: control.status.clone(),
                })
                .collect();
            let candidates: Vec<gate_engine::GateCandidate> = match security.candidates.as_ref() {
                Some(rows) => rows
                    .iter()
                    .map(|candidate| gate_engine::GateCandidate {
                        id: candidate.id.clone(),
                        title: candidate.title.clone(),
                        status: candidate.status.clone(),
                        severity: candidate.severity.clone(),
                        suppression_expires_at: candidate.suppression_expires_at.clone(),
                    })
                    .collect(),
                None => list_candidates(pool, ctx, model_id)
                    .await?
                    .into_iter()
                    .map(|candidate| gate_engine::GateCandidate {
                        id: candidate.id,
                        title: candidate.title,
                        status: candidate.status,
                        severity: candidate.severity,
                        suppression_expires_at: candidate.suppression_expires_at,
                    })
                    .collect(),
            };
            let gate_now = now();
            gate_engine::evaluate_with_candidates(
                &policy,
                &risks,
                &findings,
                &controls,
                &candidates,
                &gate_now[..10],
                &gate_now,
            )
        }
        None => gate_decision(pool, ctx, model_id, &policy).await?,
    };
    if !decision.allowed {
        let reasons: Vec<String> = decision
            .blockers
            .iter()
            .map(|blocker| format!("{} ({})", blocker.code, blocker.subject_id))
            .collect();
        return Err(AppError::Validation(format!(
            "cannot publish while the release gate blocks it: {}",
            reasons.join(", ")
        )));
    }
    Ok(())
}

async fn apply_imported_status(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    current: &str,
    raw: &str,
) -> AppResult<()> {
    let next = lifecycle_status(raw)?;
    if next == current {
        return Ok(());
    }
    crate::sql!("UPDATE threat_models SET status=?, updated_at=? WHERE id=? AND organization_id=?")
        .bind(next)
        .bind(now())
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "transition",
        None,
        json!({"from": current, "to": next, "via": "restore"}),
    )
    .await?;
    Ok(())
}

pub async fn import_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    text: &str,
    apply_identity: bool,
) -> AppResult<Architecture> {
    let (mut parsed, _) = parse_import_text(text)?;
    let live = get_model(pool, ctx, model_id).await?;
    let target_status = if apply_identity {
        parsed.status.as_deref().map(lifecycle_status).transpose()?
    } else {
        None
    };
    if let Some(next) = target_status {
        if (next == "approved" || next == "published") && next != live.status {
            let _ = get_model_for(pool, ctx, model_id, Permission::ModelApprove).await?;
        }
    }
    let issues = engines::validate(&parsed);
    if engines::validation::has_errors(&issues) {
        if target_status == Some("published") {
            let mut codes: Vec<String> = issues
                .iter()
                .filter(|issue| issue.level == "error")
                .map(|issue| issue.code.clone())
                .collect();
            codes.sort();
            codes.dedup();
            return Err(AppError::Validation(format!(
                "cannot publish while validation errors remain: {}",
                codes.join(", ")
            )));
        }
        return Err(AppError::Validation(format!(
            "import failed validation: {issues:?}"
        )));
    }
    normalize_imported_expiry(parsed.security.as_mut())?;
    validate_imported_security_for_model(pool, ctx, model_id, parsed.security.as_ref()).await?;
    let rewrite_locked = apply_identity && live.architecture_locked.as_bool();
    if rewrite_locked {
        let _ = get_model_for(pool, ctx, model_id, Permission::ModelLock).await?;
    }
    if target_status == Some("published") {
        validate_published_restore_gate(pool, ctx, model_id, &parsed).await?;
    }
    let (_, remap) = put_architecture_remapped(
        pool,
        ctx,
        model_id,
        architecture_write_from_canonical(&parsed),
        rewrite_locked,
    )
    .await?;
    if let Some(security) = parsed.security.as_mut() {
        remap_imported_security_references(security, &remap);
        apply_imported_security(pool, ctx, model_id, security).await?;
    }
    if let Some(ref policy) = parsed.analysis_policy {
        apply_imported_analysis_policy(pool, ctx, model_id, policy).await?;
    }
    if let Some(policy) = parsed.gate_policy.as_ref() {
        apply_imported_gate_policy(pool, ctx, model_id, policy.as_ref()).await?;
    }
    if let Some(ref profile) = parsed.profile {
        apply_imported_profile(pool, ctx, model_id, profile.name.clone()).await?;
    }
    apply_imported_inventory(pool, ctx, model_id, &parsed.assets, &parsed.data).await?;
    if apply_identity {
        apply_imported_identity(pool, ctx, model_id, &parsed).await?;
        if let Some(locked) = parsed.architecture_locked {
            if locked != live.architecture_locked.as_bool() {
                set_lock(pool, ctx, model_id, locked).await?;
            }
        }
        if let Some(status) = parsed.status.as_deref() {
            apply_imported_status(pool, ctx, model_id, &live.status, status).await?;
        }
    }
    get_architecture(pool, ctx, model_id).await
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportDraftView {
    pub id: String,
    pub model_id: String,
    pub status: String,
    pub format: String,
    pub can_commit: bool,
    pub issues: Vec<ValidationIssue>,
    pub diff: ArchitectureDiff,
    pub summary: ImportDraftSummary,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportDraftSummary {
    pub elements: usize,
    pub flows: usize,
    pub boundaries: usize,
}

pub async fn create_import_draft(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    text: &str,
) -> AppResult<ImportDraftView> {
    let model = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    if model.architecture_locked.as_bool() {
        return Err(AppError::Locked);
    }
    let (mut parsed, format) = parse_import_text(text)?;
    normalize_imported_expiry(parsed.security.as_mut())?;
    validate_imported_risk_statuses(parsed.security.as_ref())?;
    let issues = engines::validate(&parsed);
    let current = canonical_for_model(pool, ctx, model_id).await?;
    let preview = import_preview_model(&current, &parsed, format);
    let diff = current.diff_architecture(&preview);
    let ts = now();
    let id = new_id();
    let payload = serde_json::to_string(&parsed)?;
    let issues_json = serde_json::to_string(&issues)?;
    crate::sql!("DELETE FROM import_drafts WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql!(
        "INSERT INTO import_drafts (id, organization_id, model_id, created_by, source_format, payload_json, issues_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&ctx.user_id)
    .bind(format)
    .bind(&payload)
    .bind(&issues_json)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "import_draft",
        None,
        json!({"format": format, "can_commit": !engines::validation::has_errors(&issues)}),
    )
    .await?;
    Ok(ImportDraftView {
        id,
        model_id: model_id.to_string(),
        status: "draft".into(),
        format: format.into(),
        can_commit: !engines::validation::has_errors(&issues),
        issues,
        diff,
        summary: ImportDraftSummary {
            elements: preview.elements.len(),
            flows: preview.flows.len(),
            boundaries: preview.boundaries.len(),
        },
    })
}

pub async fn get_import_draft(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Option<ImportDraftView>> {
    load_import_draft_view(pool, ctx, model_id).await
}

async fn reuse_or_fresh_id(pool: &DbPool, table: &str, id: &str) -> AppResult<String> {
    let found: Option<String> = match table {
        "threats" => {
            crate::sql_scalar!("SELECT id FROM threats WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "threat_scenarios" => {
            crate::sql_scalar!("SELECT id FROM threat_scenarios WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "risks" => {
            crate::sql_scalar!("SELECT id FROM risks WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "control_implementations" => {
            crate::sql_scalar!("SELECT id FROM control_implementations WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "findings" => {
            crate::sql_scalar!("SELECT id FROM findings WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "remediation_tasks" => {
            crate::sql_scalar!("SELECT id FROM remediation_tasks WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "evidence" => {
            crate::sql_scalar!("SELECT id FROM evidence WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "references_table" => {
            crate::sql_scalar!("SELECT id FROM references_table WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "threat_candidates" => {
            crate::sql_scalar!("SELECT id FROM threat_candidates WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "rule_exceptions" => {
            crate::sql_scalar!("SELECT id FROM rule_exceptions WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "risk_treatments" => {
            crate::sql_scalar!("SELECT id FROM risk_treatments WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "verifications" => {
            crate::sql_scalar!("SELECT id FROM verifications WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "model_comments" => {
            crate::sql_scalar!("SELECT id FROM model_comments WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "assets" => {
            crate::sql_scalar!("SELECT id FROM assets WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        "data_objects" => {
            crate::sql_scalar!("SELECT id FROM data_objects WHERE id=?")
                .bind(id)
                .fetch_optional(pool)
                .await?
        }
        _ => None,
    };
    Ok(if found.is_some() {
        new_id()
    } else {
        id.to_string()
    })
}

/// Time written for the verification at `index` of `count` imported verifications, which the
/// file lists oldest first. See the import loop for why the times step by 1 ms.
fn imported_verification_time(
    import_ts: &str,
    import_time: Option<chrono::DateTime<chrono::FixedOffset>>,
    index: usize,
    count: usize,
) -> String {
    let Some(import_time) = import_time else {
        return import_ts.to_string();
    };
    let behind = count.saturating_sub(1).saturating_sub(index);
    let Ok(behind) = i64::try_from(behind) else {
        return import_ts.to_string();
    };
    match chrono::Duration::try_milliseconds(behind)
        .and_then(|offset| import_time.checked_sub_signed(offset))
    {
        Some(time) => time
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        None => import_ts.to_string(),
    }
}

async fn clear_security_for_import(
    pool: &DbPool,
    organization_id: &str,
    model_id: &str,
) -> AppResult<()> {
    crate::sql!(
        "DELETE FROM risk_treatments WHERE organization_id=? AND risk_id IN (
            SELECT id FROM risks WHERE model_id=? AND organization_id=?
         )",
    )
    .bind(organization_id)
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!(
        "UPDATE risks SET threat_id=NULL, scenario_id=NULL WHERE model_id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!(
        "DELETE FROM verifications WHERE organization_id=? AND implementation_id IN (
            SELECT id FROM control_implementations WHERE model_id=? AND organization_id=?
         )",
    )
    .bind(organization_id)
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!(
        "DELETE FROM threat_controls WHERE control_implementation_id IN (
            SELECT id FROM control_implementations WHERE model_id=? AND organization_id=?
         )",
    )
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!("DELETE FROM control_implementations WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    crate::sql!("DELETE FROM risks WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    crate::sql!(
        "DELETE FROM threat_scenarios WHERE organization_id=? AND threat_id IN (
            SELECT id FROM threats WHERE model_id=? AND organization_id=?
         )",
    )
    .bind(organization_id)
    .bind(model_id)
    .bind(organization_id)
    .execute(pool)
    .await?;
    crate::sql!("DELETE FROM threats WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(organization_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn map_imported_relation(
    related_type: Option<&str>,
    related_id: Option<&str>,
    threat_ids: &std::collections::HashMap<String, String>,
    scenario_ids: &std::collections::HashMap<String, String>,
    risk_ids: &std::collections::HashMap<String, String>,
    control_ids: &std::collections::HashMap<String, String>,
    finding_ids: &std::collections::HashMap<String, String>,
    remediation_ids: &std::collections::HashMap<String, String>,
    candidate_ids: &std::collections::HashMap<String, String>,
) -> AppResult<(Option<String>, Option<String>)> {
    let related_type = related_type
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let related_id = related_id.map(str::trim).filter(|value| !value.is_empty());
    let (Some(related_type), Some(related_id)) = (related_type, related_id) else {
        return Ok((None, None));
    };
    let mapped = match related_type {
        "threat" => threat_ids.get(related_id).cloned(),
        "scenario" => scenario_ids.get(related_id).cloned(),
        "risk" => risk_ids.get(related_id).cloned(),
        "control" => control_ids.get(related_id).cloned(),
        "finding" => finding_ids.get(related_id).cloned(),
        "remediation" => remediation_ids.get(related_id).cloned(),
        "candidate" => candidate_ids.get(related_id).cloned(),
        other => {
            return Err(AppError::Validation(format!(
                "imported relation type {other} is not supported"
            )));
        }
    };
    let Some(mapped) = mapped else {
        return Err(AppError::Validation(format!(
            "imported {related_type} relation is not in the file"
        )));
    };
    Ok((Some(related_type.to_string()), Some(mapped)))
}

/// Imported rule exceptions go through the same expiry check as the API create and update, so an
/// import, a committed draft, a restored snapshot, or an applied template cannot store an
/// expiry the API would reject, and an RFC3339 expiry with an offset is stored in UTC like
/// one recorded through the API. Runs before any write so a rejected file changes nothing.
fn normalize_imported_exception_expiry(
    security: Option<&mut crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    for row in security.rule_exceptions.as_deref_mut().unwrap_or(&mut []) {
        row.expires_at = normalize_exception_expiry(row.expires_at.as_deref()).map_err(|_| {
            AppError::Validation(format!(
                "imported rule exception {} expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp",
                row.rule_id
            ))
        })?;
    }
    Ok(())
}

/// Imported candidates go through the same suppression expiry check as the suppress API, so an
/// import, a committed draft, a restored snapshot, or an applied template cannot store an expiry
/// the suppress API would reject. An RFC3339 expiry with an offset is stored in UTC, which matters
/// because the pending-review SQL compares a stored timestamp with now as text. Runs before any
/// write so a rejected file changes nothing.
fn normalize_imported_suppression_expiry(
    security: Option<&mut crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    for row in security.candidates.as_deref_mut().unwrap_or(&mut []) {
        row.suppression_expires_at =
            normalize_suppression_expiry(row.suppression_expires_at.as_deref()).map_err(|_| {
                AppError::Validation(format!(
                    "imported candidate {} suppression_expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp",
                    row.id
                ))
            })?;
    }
    Ok(())
}

/// Imported treatments go through the same acceptance review date check as `treat` and the
/// status patch, so an import, a committed draft, a restored snapshot, or an applied template
/// cannot store a review date the API would reject. The value is kept as written, because the
/// expiry check compares it with today as text. Runs before any write so a rejected file
/// changes nothing.
fn normalize_imported_acceptance_expiry(
    security: Option<&mut crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    for row in security.treatments.as_deref_mut().unwrap_or(&mut []) {
        row.accept_expires_at =
            normalize_acceptance_expiry(row.accept_expires_at.as_deref()).map_err(|_| {
                AppError::Validation(format!(
                    "imported treatment {} accept_expires_at must be a YYYY-MM-DD date or an RFC3339 timestamp",
                    row.id
                ))
            })?;
    }
    Ok(())
}

/// Every expiry an imported security block carries that the API validates on write.
fn normalize_imported_expiry(
    security: Option<&mut crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    normalize_imported_exception_expiry(Some(&mut *security))?;
    normalize_imported_suppression_expiry(Some(&mut *security))?;
    normalize_imported_acceptance_expiry(Some(security))
}

fn normalized_imported_risk_status(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("open".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !RISK_STATUSES.contains(&lower.as_str()) {
        return Err(AppError::Validation(format!(
            "imported risk status `{trimmed}` is invalid; must be one of: {}",
            RISK_STATUSES.join(", ")
        )));
    }
    Ok(lower)
}

fn validate_imported_risk_statuses(
    security: Option<&crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    for risk in &security.risks {
        let _ = normalized_imported_risk_status(&risk.status)?;
    }
    Ok(())
}

/// Validate imported risk statuses and enforce `risk.override` before any database writes happen.
///
/// A caller who holds `model.write` without `risk.override` may re-import unchanged acceptances
/// and score overrides that the target model already carries, but cannot accept a risk, introduce
/// or alter a score override, or add/change/clear an `accept` treatment (including its review date).
async fn validate_imported_security_for_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    security: Option<&crate::canonical::SecurityExport>,
) -> AppResult<()> {
    let Some(security) = security else {
        return Ok(());
    };
    validate_imported_risk_statuses(Some(security))?;

    let has_risk_override = match get_model_for(pool, ctx, model_id, Permission::RiskOverride).await
    {
        Ok(_) => true,
        Err(AppError::Forbidden) => false,
        Err(err) => return Err(err),
    };
    if has_risk_override {
        return Ok(());
    }

    let existing_risks: std::collections::HashMap<String, Risk> = crate::sql_as!(
        Risk,
        "SELECT * FROM risks WHERE model_id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|risk| (risk.id.clone(), risk))
    .collect();

    let existing_treatments = crate::sql_as!(
        RiskTreatment,
        "SELECT t.* FROM risk_treatments t
         JOIN risks r ON r.id = t.risk_id AND r.organization_id = t.organization_id
         WHERE r.model_id=? AND t.organization_id=?
         ORDER BY t.created_at ASC, t.id ASC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;

    type AcceptTreatmentSig = (String, Option<String>, Option<String>);
    let mut existing_accepts: std::collections::HashMap<String, Vec<AcceptTreatmentSig>> =
        std::collections::HashMap::new();
    for row in existing_treatments {
        if row.strategy.trim().eq_ignore_ascii_case("accept") {
            let status = if row.status.trim().is_empty() {
                "planned".to_string()
            } else {
                row.status.trim().to_string()
            };
            existing_accepts.entry(row.risk_id).or_default().push((
                status,
                nonempty(row.notes.as_deref()),
                nonempty(row.accept_expires_at.as_deref()),
            ));
        }
    }

    let mut imported_accepts: std::collections::HashMap<String, Vec<AcceptTreatmentSig>> =
        std::collections::HashMap::new();
    if let Some(treatments) = security.treatments.as_deref() {
        for row in treatments {
            if row.strategy.trim().eq_ignore_ascii_case("accept") {
                let status = if row.status.trim().is_empty() {
                    "planned".to_string()
                } else {
                    row.status.trim().to_string()
                };
                imported_accepts
                    .entry(row.risk_id.clone())
                    .or_default()
                    .push((
                        status,
                        nonempty(row.notes.as_deref()),
                        nonempty(row.accept_expires_at.as_deref()),
                    ));
            }
        }
    }

    for risk in &security.risks {
        let status = normalized_imported_risk_status(&risk.status)?;
        let existing = existing_risks.get(&risk.id);

        if status == "accepted" {
            let already_accepted = existing
                .map(|row| row.status.trim().eq_ignore_ascii_case("accepted"))
                .unwrap_or(false);
            if !already_accepted {
                return Err(AppError::Forbidden);
            }
        }

        let existing_override_breakdown = existing
            .and_then(|row| row.override_breakdown_json.as_deref())
            .and_then(parse_risk_breakdown);
        let existing_override_score = existing.and_then(|row| row.override_score);
        let existing_override_reason =
            existing.and_then(|row| nonempty(row.override_reason.as_deref()));

        let imported_override_reason = nonempty(risk.override_reason.as_deref());
        let override_changed = risk.override_breakdown != existing_override_breakdown
            || imported_override_reason != existing_override_reason
            || (risk.override_score.is_some() && risk.override_score != existing_override_score)
            || (risk.override_score.is_none()
                && risk.override_breakdown.is_none()
                && existing_override_score.is_some());
        if override_changed {
            return Err(AppError::Forbidden);
        }

        if status == "accepted" {
            let existing_list = existing_accepts
                .get(&risk.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let imported_list = imported_accepts
                .get(&risk.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if imported_list != existing_list {
                return Err(AppError::Forbidden);
            }
        }
    }

    for (risk_id, imported_list) in &imported_accepts {
        let existing_list = existing_accepts
            .get(risk_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if imported_list.as_slice() != existing_list {
            return Err(AppError::Forbidden);
        }
    }

    Ok(())
}

async fn apply_imported_security(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    security: &crate::canonical::SecurityExport,
) -> AppResult<()> {
    clear_security_for_import(pool, &ctx.organization_id, model_id).await?;
    // Imported risks carry the breakdown their score was calculated from, and the score is derived
    // from it again here rather than trusted from the file. The active model decides which factors
    // are legal, the same rule `create_risk` applies.
    let risk_def = v1::default_risk_def(pool, &ctx.organization_id).await?;
    let mut threat_ids = std::collections::HashMap::new();
    for threat in &security.threats {
        threat_ids.insert(
            threat.id.clone(),
            reuse_or_fresh_id(pool, "threats", &threat.id).await?,
        );
    }
    let mut scenario_ids = std::collections::HashMap::new();
    for scenario in &security.scenarios {
        scenario_ids.insert(
            scenario.id.clone(),
            reuse_or_fresh_id(pool, "threat_scenarios", &scenario.id).await?,
        );
    }
    let mut risk_ids = std::collections::HashMap::new();
    for risk in &security.risks {
        risk_ids.insert(
            risk.id.clone(),
            reuse_or_fresh_id(pool, "risks", &risk.id).await?,
        );
    }
    let mut control_ids = std::collections::HashMap::new();
    for control in &security.controls {
        control_ids.insert(
            control.id.clone(),
            reuse_or_fresh_id(pool, "control_implementations", &control.id).await?,
        );
    }
    if security.findings.is_some() {
        crate::sql!(
            "DELETE FROM remediation_tasks WHERE organization_id=? AND finding_id IN (
                SELECT id FROM findings WHERE model_id=? AND organization_id=?
             )",
        )
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
        crate::sql!("DELETE FROM findings WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    if security.evidence.is_some() {
        crate::sql!(
            "DELETE FROM evidence WHERE model_id=? AND organization_id=? AND kind != 'file'
             AND (storage_ref IS NULL OR storage_ref = '')",
        )
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    if security.references.is_some() {
        crate::sql!("DELETE FROM references_table WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    if security.comments.is_some() {
        crate::sql!("DELETE FROM model_comments WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    if security.requirements.is_some() {
        crate::sql!("DELETE FROM security_requirements WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    let mut finding_ids = std::collections::HashMap::new();
    for finding in security.findings.as_deref().unwrap_or(&[]) {
        finding_ids.insert(
            finding.id.clone(),
            reuse_or_fresh_id(pool, "findings", &finding.id).await?,
        );
    }
    let mut remediation_ids = std::collections::HashMap::new();
    for task in security.remediations.as_deref().unwrap_or(&[]) {
        remediation_ids.insert(
            task.id.clone(),
            reuse_or_fresh_id(pool, "remediation_tasks", &task.id).await?,
        );
    }
    let mut evidence_ids = std::collections::HashMap::new();
    for row in security.evidence.as_deref().unwrap_or(&[]) {
        evidence_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "evidence", &row.id).await?,
        );
    }
    let mut reference_ids = std::collections::HashMap::new();
    for row in security.references.as_deref().unwrap_or(&[]) {
        reference_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "references_table", &row.id).await?,
        );
    }
    if security.candidates.is_some() {
        crate::sql!("UPDATE threats SET candidate_id=NULL WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
        crate::sql!("DELETE FROM threat_candidates WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    if security.rule_exceptions.is_some() {
        crate::sql!("DELETE FROM rule_exceptions WHERE model_id=? AND organization_id=?")
            .bind(model_id)
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    let mut candidate_ids = std::collections::HashMap::new();
    for row in security.candidates.as_deref().unwrap_or(&[]) {
        candidate_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "threat_candidates", &row.id).await?,
        );
    }
    let mut exception_ids = std::collections::HashMap::new();
    for row in security.rule_exceptions.as_deref().unwrap_or(&[]) {
        exception_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "rule_exceptions", &row.id).await?,
        );
    }
    let mut treatment_ids = std::collections::HashMap::new();
    for row in security.treatments.as_deref().unwrap_or(&[]) {
        treatment_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "risk_treatments", &row.id).await?,
        );
    }
    let mut verification_ids = std::collections::HashMap::new();
    for row in security.verifications.as_deref().unwrap_or(&[]) {
        verification_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "verifications", &row.id).await?,
        );
    }
    let mut comment_ids = std::collections::HashMap::new();
    for row in security.comments.as_deref().unwrap_or(&[]) {
        comment_ids.insert(
            row.id.clone(),
            reuse_or_fresh_id(pool, "model_comments", &row.id).await?,
        );
    }
    let ts = now();
    for row in security.candidates.as_deref().unwrap_or(&[]) {
        let id = candidate_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO threat_candidates (id, organization_id, model_id, analysis_run_id, rule_id, rule_version, rule_pack_version, library_id, fingerprint, title, status, severity, confidence, generated_by, affected_element_ids_json, evidence_json, recommendations_json, explanation_json, taxonomy_json, assignee, suppression_reason, suppression_expires_at, created_at, updated_at)
             VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&row.rule_id)
        .bind(&row.rule_version)
        .bind(&row.rule_pack_version)
        .bind(&row.library_id)
        .bind(&row.fingerprint)
        .bind(&row.title)
        .bind(&row.status)
        .bind(&row.severity)
        .bind(row.confidence)
        .bind(&row.generated_by)
        .bind(serde_json::to_string(&row.affected_element_ids).unwrap_or_else(|_| "[]".into()))
        .bind(serde_json::to_string(&row.evidence).unwrap_or_else(|_| "{}".into()))
        .bind(serde_json::to_string(&row.recommendations).unwrap_or_else(|_| "[]".into()))
        .bind(serde_json::to_string(&row.explanation).unwrap_or_else(|_| "{}".into()))
        .bind(serde_json::to_string(&row.taxonomy).unwrap_or_else(|_| "[]".into()))
        .bind(&row.assignee)
        .bind(&row.suppression_reason)
        .bind(&row.suppression_expires_at)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for threat in &security.threats {
        let title = threat.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported threat title is required".into(),
            ));
        }
        let id = threat_ids.get(&threat.id).unwrap();
        let candidate_id = match threat
            .candidate_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(source) => Some(candidate_ids.get(source).cloned().ok_or_else(|| {
                AppError::Validation("imported threat candidate is not in the file".into())
            })?),
            None => None,
        };
        let generated_by = threat
            .generated_by
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("import");
        let taxonomy = serde_json::to_string(&threat.taxonomy)?;
        let affected = serde_json::to_string(&threat.affected_element_ids)?;
        crate::sql!(
            "INSERT INTO threats (id, organization_id, model_id, candidate_id, library_id, title, description, status, severity, stride, generated_by, confidence, affected_element_ids_json, evidence_ids_json, taxonomy_json, created_by, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, '[]', ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&candidate_id)
        .bind(&threat.library_id)
        .bind(title)
        .bind(&threat.description)
        .bind(if threat.status.trim().is_empty() { "open" } else { threat.status.trim() })
        .bind(if threat.severity.trim().is_empty() { "medium" } else { threat.severity.trim() })
        .bind(&threat.stride)
        .bind(generated_by)
        .bind(affected)
        .bind(taxonomy)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for scenario in &security.scenarios {
        let Some(threat_id) = threat_ids.get(&scenario.threat_id) else {
            return Err(AppError::Validation(
                "imported scenario threat is not in the file".into(),
            ));
        };
        let title = scenario.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported scenario title is required".into(),
            ));
        }
        let id = scenario_ids.get(&scenario.id).unwrap();
        crate::sql!(
            "INSERT INTO threat_scenarios (id, organization_id, threat_id, title, description, actor, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(threat_id)
        .bind(title)
        .bind(&scenario.description)
        .bind(&scenario.actor)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for risk in &security.risks {
        let title = risk.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported risk title is required".into(),
            ));
        }
        let threat_id = match risk.threat_id.as_deref() {
            Some(id) => Some(threat_ids.get(id).cloned().ok_or_else(|| {
                AppError::Validation("imported risk threat is not in the file".into())
            })?),
            None => None,
        };
        let scenario_id = match risk.scenario_id.as_deref() {
            Some(id) => Some(scenario_ids.get(id).cloned().ok_or_else(|| {
                AppError::Validation("imported risk scenario is not in the file".into())
            })?),
            None => None,
        };
        let id = risk_ids.get(&risk.id).unwrap();
        let status = normalized_imported_risk_status(&risk.status)?;
        let import_def = match risk
            .calculated_breakdown
            .as_ref()
            .map(|breakdown| breakdown.method())
        {
            Some(method) if method == risk_def.method => risk_def.clone(),
            // The file was scored with a method the organization no longer defaults to. Read it
            // back with that method's own ladder so the stored score keeps its meaning.
            Some(method) => risk_engine::RiskModelDef::for_method(method),
            None => risk_def.clone(),
        };
        let Some(calculated_breakdown) = risk.calculated_breakdown.as_ref() else {
            return Err(AppError::Validation(format!(
                "imported risk {}: calculated_breakdown is required",
                risk.id
            )));
        };
        let calculated = risk_engine::score(&import_def, calculated_breakdown)
            .map_err(|error| AppError::Validation(format!("imported risk {}: {error}", risk.id)))?;
        let override_scored = match &risk.override_breakdown {
            Some(breakdown) => {
                Some(risk_engine::score(&import_def, breakdown).map_err(|error| {
                    AppError::Validation(format!("imported risk {} override: {error}", risk.id))
                })?)
            }
            None => None,
        };
        let breakdown_json = risk_breakdown_json(&calculated.breakdown)?;
        let override_breakdown_json = match &override_scored {
            Some(scored) => Some(risk_breakdown_json(&scored.breakdown)?),
            None => None,
        };
        // The stored final score is the override's when there is one, otherwise the calculated
        // one: re-deriving both keeps the pair consistent with the breakdown.
        let final_score = override_scored
            .as_ref()
            .map_or(calculated.score, |scored| scored.score);
        // A re-score history travels with the file. Its breakdown belongs to the method it was
        // scored with, which is exactly why the risk was re-scored, so it is validated against that
        // method's own rules rather than against the model now in force.
        let original_breakdown_json = match &risk.original_breakdown {
            Some(breakdown) => {
                let def = risk_engine::RiskModelDef::for_method(breakdown.method());
                risk_engine::score(&def, breakdown).map_err(|error| {
                    AppError::Validation(format!("imported risk {} original: {error}", risk.id))
                })?;
                Some(risk_breakdown_json(breakdown)?)
            }
            None => None,
        };
        let original_scoring_method = risk
            .original_breakdown
            .as_ref()
            .map(|breakdown| breakdown.method().as_str().to_string())
            .or_else(|| risk.original_scoring_method.clone());
        crate::sql!(
            "INSERT INTO risks (id, organization_id, model_id, threat_id, scenario_id, title, status, scoring_method, calculated_breakdown_json, calculated_score, override_breakdown_json, override_score, final_score, override_reason, original_scoring_method, original_breakdown_json, original_score, rescored_by, rescored_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&threat_id)
        .bind(&scenario_id)
        .bind(title)
        .bind(&status)
        .bind(calculated.breakdown.method().as_str())
        .bind(&breakdown_json)
        .bind(calculated.score)
        .bind(&override_breakdown_json)
        .bind(override_scored.as_ref().map(|scored| scored.score))
        .bind(final_score)
        .bind(&risk.override_reason)
        .bind(&original_scoring_method)
        .bind(&original_breakdown_json)
        // The original total is what the file states; the platform does not re-derive a historical
        // figure, it records the one that was taken at the time.
        .bind(risk.original_score)
        .bind(&risk.rescored_by)
        .bind(&risk.rescored_at)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for control in &security.controls {
        let control_id = control.control_id.trim();
        if control_id.is_empty() {
            return Err(AppError::Validation(
                "imported control_id is required".into(),
            ));
        }
        let id = control_ids.get(&control.id).unwrap();
        let status = if control.status.trim().is_empty() {
            "not_implemented"
        } else {
            control.status.trim()
        };
        let primary_threat = control
            .threat_ids
            .iter()
            .find_map(|threat_id| threat_ids.get(threat_id))
            .cloned();
        crate::sql!(
            "INSERT INTO control_implementations (id, organization_id, model_id, control_id, threat_id, status, owner, notes, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(control_id)
        .bind(&primary_threat)
        .bind(status)
        .bind(&control.owner)
        .bind(&control.notes)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
        for threat_id in &control.threat_ids {
            let Some(mapped) = threat_ids.get(threat_id) else {
                continue;
            };
            crate::sql!(
                "INSERT INTO threat_controls (threat_id, control_implementation_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(mapped)
            .bind(id)
            .execute(pool)
            .await?;
        }
    }
    // An export lists treatments oldest first but does not carry their times, and the latest
    // treatment decides a risk's acceptance review date (gate, Risks inbox, search, reports).
    // Stamping every imported treatment with the import time leaves "latest" to the id tie
    // break, so a file whose treatment ids do not sort in time order could make an earlier
    // acceptance the latest one. Keep the file order instead, as imported verifications do:
    // the last treatment gets the import time and each earlier one is 1 ms before the next.
    let treatment_rows = security.treatments.as_deref().unwrap_or(&[]);
    let treatment_import_time = chrono::DateTime::parse_from_rfc3339(&ts).ok();
    for (index, row) in treatment_rows.iter().enumerate() {
        let Some(risk_id) = risk_ids.get(&row.risk_id) else {
            return Err(AppError::Validation(
                "imported treatment risk is not in the file".into(),
            ));
        };
        let strategy = row.strategy.trim().to_ascii_lowercase();
        if !matches!(
            strategy.as_str(),
            "mitigate" | "accept" | "avoid" | "transfer" | "reject" | "lifecycle"
        ) {
            return Err(AppError::Validation(
                "imported treatment strategy is not supported".into(),
            ));
        }
        let id = treatment_ids.get(&row.id).unwrap();
        let status = if row.status.trim().is_empty() {
            "planned"
        } else {
            row.status.trim()
        };
        crate::sql!(
            "INSERT INTO risk_treatments (id, organization_id, risk_id, strategy, status, notes, created_by, created_at, accept_expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(risk_id)
        .bind(&strategy)
        .bind(status)
        .bind(&row.notes)
        .bind(&ctx.user_id)
        .bind(imported_verification_time(
            &ts,
            treatment_import_time,
            index,
            treatment_rows.len(),
        ))
        .bind(nonempty(row.accept_expires_at.as_deref()))
        .execute(pool)
        .await?;
    }
    // An export lists verifications oldest first but does not carry their times, and the
    // stored technical report and the verification history order them by created_at. Stamping
    // every imported verification with the import time leaves that order undecided, and the
    // newest-first report could then print an earlier result. Keep the file order instead:
    // the last verification gets the import time and each earlier one is 1 ms before the next.
    let verification_rows = security.verifications.as_deref().unwrap_or(&[]);
    let import_time = chrono::DateTime::parse_from_rfc3339(&ts).ok();
    for (index, row) in verification_rows.iter().enumerate() {
        let Some(implementation_id) = control_ids.get(&row.implementation_id) else {
            return Err(AppError::Validation(
                "imported verification control is not in the file".into(),
            ));
        };
        let result = row.result.trim().to_ascii_lowercase();
        if !matches!(result.as_str(), "pass" | "partial" | "fail") {
            return Err(AppError::Validation(
                "imported verification result must be pass, partial, or fail".into(),
            ));
        }
        let id = verification_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO verifications (id, organization_id, implementation_id, result, notes, actor_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(implementation_id)
        .bind(&result)
        .bind(&row.notes)
        .bind(&ctx.user_id)
        .bind(imported_verification_time(
            &ts,
            import_time,
            index,
            verification_rows.len(),
        ))
        .execute(pool)
        .await?;
    }
    for finding in security.findings.as_deref().unwrap_or(&[]) {
        let title = finding.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported finding title is required".into(),
            ));
        }
        let threat_id = match finding.threat_id.as_deref() {
            Some(id) => Some(threat_ids.get(id).cloned().ok_or_else(|| {
                AppError::Validation("imported finding threat is not in the file".into())
            })?),
            None => None,
        };
        let risk_id = match finding.risk_id.as_deref() {
            Some(id) => Some(risk_ids.get(id).cloned().ok_or_else(|| {
                AppError::Validation("imported finding risk is not in the file".into())
            })?),
            None => None,
        };
        let id = finding_ids.get(&finding.id).unwrap();
        let status = if finding.status.trim().is_empty() {
            "open"
        } else {
            finding.status.trim()
        };
        let severity = if finding.severity.trim().is_empty() {
            "medium"
        } else {
            finding.severity.trim()
        };
        let source = if finding.source.trim().is_empty() {
            "import"
        } else {
            finding.source.trim()
        };
        crate::sql!(
            "INSERT INTO findings (id, organization_id, model_id, threat_id, risk_id, title, status, severity, source, fingerprint, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&threat_id)
        .bind(&risk_id)
        .bind(title)
        .bind(status)
        .bind(severity)
        .bind(source)
        .bind(&finding.fingerprint)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for task in security.remediations.as_deref().unwrap_or(&[]) {
        let Some(finding_id) = finding_ids.get(&task.finding_id) else {
            return Err(AppError::Validation(
                "imported remediation finding is not in the file".into(),
            ));
        };
        let title = task.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported remediation title is required".into(),
            ));
        }
        let id = remediation_ids.get(&task.id).unwrap();
        let status = if task.status.trim().is_empty() {
            "open"
        } else {
            task.status.trim()
        };
        crate::sql!(
            "INSERT INTO remediation_tasks (id, organization_id, finding_id, title, status, assignee, due_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(finding_id)
        .bind(title)
        .bind(status)
        .bind(&task.assignee)
        .bind(&task.due_at)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for row in security.evidence.as_deref().unwrap_or(&[]) {
        if row.kind == "file" {
            continue;
        }
        let title = row.title.trim();
        if title.is_empty() {
            return Err(AppError::Validation(
                "imported evidence title is required".into(),
            ));
        }
        let (related_type, related_id) = map_imported_relation(
            row.related_type.as_deref(),
            row.related_id.as_deref(),
            &threat_ids,
            &scenario_ids,
            &risk_ids,
            &control_ids,
            &finding_ids,
            &remediation_ids,
            &candidate_ids,
        )?;
        let id = evidence_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO evidence (id, organization_id, model_id, kind, title, body, url, related_type, related_id, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(row.kind.trim())
        .bind(title)
        .bind(&row.body)
        .bind(&row.url)
        .bind(&related_type)
        .bind(&related_id)
        .bind(&ctx.user_id)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for row in security.references.as_deref().unwrap_or(&[]) {
        let (related_type, related_id) = map_imported_relation(
            Some(row.related_type.as_str()),
            Some(row.related_id.as_str()),
            &threat_ids,
            &scenario_ids,
            &risk_ids,
            &control_ids,
            &finding_ids,
            &remediation_ids,
            &candidate_ids,
        )?;
        let Some(related_type) = related_type else {
            return Err(AppError::Validation(
                "imported reference record is not in the file".into(),
            ));
        };
        let Some(related_id) = related_id else {
            return Err(AppError::Validation(
                "imported reference record is not in the file".into(),
            ));
        };
        let id = reference_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO references_table (id, organization_id, model_id, related_type, related_id, url, title, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(related_type)
        .bind(related_id)
        .bind(&row.url)
        .bind(&row.title)
        .bind(&ctx.user_id)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for row in security.rule_exceptions.as_deref().unwrap_or(&[]) {
        let id = exception_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO rule_exceptions (id, organization_id, model_id, rule_id, reason, expires_at, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&row.rule_id)
        .bind(&row.reason)
        .bind(&row.expires_at)
        .bind(&ctx.user_id)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    for row in security.comments.as_deref().unwrap_or(&[]) {
        let body = row.body.trim();
        if body.is_empty() {
            return Err(AppError::Validation(
                "imported comment body is required".into(),
            ));
        }
        let (related_type, related_id) = map_imported_relation(
            row.related_type.as_deref(),
            row.related_id.as_deref(),
            &threat_ids,
            &scenario_ids,
            &risk_ids,
            &control_ids,
            &finding_ids,
            &remediation_ids,
            &candidate_ids,
        )?;
        let author_id: Option<String> =
            crate::sql_scalar!("SELECT id FROM users WHERE id=? AND organization_id=?")
                .bind(&row.author_id)
                .bind(&ctx.organization_id)
                .fetch_optional(pool)
                .await?;
        let id = comment_ids.get(&row.id).unwrap();
        crate::sql!(
            "INSERT INTO model_comments (id, organization_id, model_id, author_id, body, related_type, related_id, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(author_id.as_deref().unwrap_or(&ctx.user_id))
        .bind(body)
        .bind(&related_type)
        .bind(&related_id)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    // Requirements travel last so their threat and control links can use the ids the records
    // above were written under; a link whose record is not in the file is dropped rather than
    // left dangling.
    let existing_elements: Vec<String> = crate::sql_scalar!(
        "SELECT id FROM architecture_elements WHERE model_id=? AND organization_id=?",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    for row in security.requirements.as_deref().unwrap_or(&[]) {
        let threat_id = row
            .threat_id
            .as_ref()
            .and_then(|id| threat_ids.get(id))
            .cloned();
        let control_implementation_id = row
            .control_implementation_id
            .as_ref()
            .and_then(|id| control_ids.get(id))
            .cloned();
        let element_ids: Vec<String> = row
            .element_ids
            .iter()
            .filter(|id| existing_elements.contains(id))
            .cloned()
            .collect();
        crate::sql!(
            "INSERT INTO security_requirements (id, organization_id, model_id, code, title, statement, rationale, status, priority, threat_id, control_implementation_id, element_ids_json, verification_method, verification_procedure, created_by, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&row.code)
        .bind(&row.title)
        .bind(&row.statement)
        .bind(&row.rationale)
        .bind(&row.status)
        .bind(&row.priority)
        .bind(&threat_id)
        .bind(&control_implementation_id)
        .bind(serde_json::to_string(&element_ids)?)
        .bind(&row.verification_method)
        .bind(&row.verification_procedure)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn commit_import_draft(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Architecture> {
    get_model_for(&state.pool, ctx, model_id, Permission::ModelWrite).await?;
    let (source_format, mut parsed) =
        load_import_payload_with_format(&state.pool, ctx, model_id).await?;
    let issues = engines::validate(&parsed);
    normalize_imported_expiry(parsed.security.as_mut())?;
    if engines::validation::has_errors(&issues) {
        return Err(AppError::Validation(
            "import draft has validation errors".into(),
        ));
    }
    validate_imported_security_for_model(&state.pool, ctx, model_id, parsed.security.as_ref())
        .await?;

    // CycloneDX / SPDX commits into a populated model are additive: keep architecture,
    // identity, data objects, and security, and merge SBOM components into assets.
    // Empty models still take the full SBOM draft (including light architecture + name).
    // Canonical JSON/YAML, Threat Dragon, OpenAPI, and other formats keep replacement.
    let architecture = if engines::sbom::is_sbom_format(&source_format) {
        let current = canonical_for_model(&state.pool, ctx, model_id).await?;
        if engines::sbom::model_has_existing_structure(&current) {
            apply_sbom_inventory_merge(&state.pool, ctx, model_id, &parsed.assets).await?;
            get_architecture(&state.pool, ctx, model_id).await?
        } else {
            let (architecture, remap) = put_architecture_remapped(
                &state.pool,
                ctx,
                model_id,
                architecture_write_from_canonical(&parsed),
                false,
            )
            .await?;
            if let Some(security) = parsed.security.as_mut() {
                remap_imported_security_references(security, &remap);
                apply_imported_security(&state.pool, ctx, model_id, security).await?;
            }
            if let Some(ref policy) = parsed.analysis_policy {
                apply_imported_analysis_policy(&state.pool, ctx, model_id, policy).await?;
            }
            if let Some(policy) = parsed.gate_policy.as_ref() {
                apply_imported_gate_policy(&state.pool, ctx, model_id, policy.as_ref()).await?;
            }
            if let Some(ref profile) = parsed.profile {
                apply_imported_profile(&state.pool, ctx, model_id, profile.name.clone()).await?;
            }
            apply_imported_inventory(&state.pool, ctx, model_id, &parsed.assets, &parsed.data)
                .await?;
            apply_imported_identity(&state.pool, ctx, model_id, &parsed).await?;
            architecture
        }
    } else {
        let (architecture, remap) = put_architecture_remapped(
            &state.pool,
            ctx,
            model_id,
            architecture_write_from_canonical(&parsed),
            false,
        )
        .await?;
        if let Some(security) = parsed.security.as_mut() {
            remap_imported_security_references(security, &remap);
            apply_imported_security(&state.pool, ctx, model_id, security).await?;
        }
        if let Some(ref policy) = parsed.analysis_policy {
            apply_imported_analysis_policy(&state.pool, ctx, model_id, policy).await?;
        }
        if let Some(policy) = parsed.gate_policy.as_ref() {
            apply_imported_gate_policy(&state.pool, ctx, model_id, policy.as_ref()).await?;
        }
        if let Some(ref profile) = parsed.profile {
            apply_imported_profile(&state.pool, ctx, model_id, profile.name.clone()).await?;
        }
        apply_imported_inventory(&state.pool, ctx, model_id, &parsed.assets, &parsed.data).await?;
        apply_imported_identity(&state.pool, ctx, model_id, &parsed).await?;
        architecture
    };
    crate::sql!("DELETE FROM import_drafts WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(&state.pool)
        .await?;
    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "import_commit",
        None,
        json!({ "format": source_format }),
    )
    .await?;
    maybe_policy_analysis(state, ctx, model_id, "save").await?;
    Ok(architecture)
}

pub async fn discard_import_draft(pool: &DbPool, ctx: &TenantCtx, model_id: &str) -> AppResult<()> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let result = crate::sql!("DELETE FROM import_drafts WHERE model_id=? AND organization_id=?")
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("import draft".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "import_discard",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

fn parse_import_text(text: &str) -> AppResult<(CanonicalModel, &'static str)> {
    crate::engines::import::parse_import(text).map_err(AppError::Validation)
}

fn architecture_write_from_canonical(parsed: &CanonicalModel) -> ArchitectureWrite {
    ArchitectureWrite {
        elements: parsed
            .elements
            .iter()
            .map(|e| ElementWrite {
                id: Some(e.id.clone()),
                type_name: e.type_name.clone(),
                subtype: e.subtype.clone(),
                name: e.name.clone(),
                description: e.description.clone(),
                position: e.position.clone(),
                size: e.size.clone(),
                tags: e.tags.clone(),
                properties: e.properties.clone(),
                boundary_ids: e.boundary_ids.clone(),
            })
            .collect(),
        flows: parsed
            .flows
            .iter()
            .map(|f| FlowWrite {
                id: Some(f.id.clone()),
                source_id: f.source_id.clone(),
                target_id: f.target_id.clone(),
                name: f.name.clone(),
                protocol: f.protocol.clone(),
                authentication: f.authentication.clone(),
                encryption: f.encryption.clone(),
                data_ids: f.data_ids.clone(),
                properties: f.properties.clone(),
            })
            .collect(),
        boundaries: parsed
            .boundaries
            .iter()
            .map(|b| BoundaryWrite {
                id: Some(b.id.clone()),
                name: b.name.clone(),
                parent_id: b.parent_id.clone(),
                position: b.position.clone(),
                size: b.size.clone(),
                member_ids: b.member_ids.clone(),
                properties: b.properties.clone(),
            })
            .collect(),
    }
}

async fn load_import_payload_with_format(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<(String, CanonicalModel)> {
    let row: Option<(String, String)> = sqlx::query_as(crate::db::translate(
        "SELECT source_format, payload_json FROM import_drafts WHERE model_id=? AND organization_id=?",
    ).as_ref())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let (format, payload) = row.ok_or_else(|| AppError::NotFound("import draft".into()))?;
    Ok((format, CanonicalModel::from_json(&payload)?))
}

fn import_preview_model(
    current: &CanonicalModel,
    parsed: &CanonicalModel,
    format: &str,
) -> CanonicalModel {
    if engines::sbom::is_sbom_format(format) {
        engines::sbom::merge_sbom_draft(current, parsed)
    } else {
        parsed.clone()
    }
}

async fn load_import_draft_view(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Option<ImportDraftView>> {
    let _ = get_model(pool, ctx, model_id).await?;
    let row: Option<(String, String, String, String)> = sqlx::query_as(crate::db::translate(
        "SELECT id, source_format, payload_json, issues_json FROM import_drafts WHERE model_id=? AND organization_id=?",
    ).as_ref())
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    // A model with no pending import is a normal state, not a missing resource:
    // every workspace load asks for the draft, so answering 404 here turned an
    // ordinary "nothing staged" into a console error on each visit.
    let Some((id, format, payload, issues_json)) = row else {
        return Ok(None);
    };
    let parsed = CanonicalModel::from_json(&payload)?;
    let issues: Vec<ValidationIssue> = serde_json::from_str(&issues_json).unwrap_or_default();
    let current = canonical_for_model(pool, ctx, model_id).await?;
    let preview = import_preview_model(&current, &parsed, &format);
    Ok(Some(ImportDraftView {
        id,
        model_id: model_id.to_string(),
        status: "draft".into(),
        format,
        can_commit: !engines::validation::has_errors(&issues),
        issues,
        diff: current.diff_architecture(&preview),
        summary: ImportDraftSummary {
            elements: preview.elements.len(),
            flows: preview.flows.len(),
            boundaries: preview.boundaries.len(),
        },
    }))
}

pub async fn list_audit(
    pool: &DbPool,
    ctx: &TenantCtx,
    action: Option<&str>,
    resource_type: Option<&str>,
) -> AppResult<Vec<AuditEvent>> {
    ctx.require(Permission::AuditRead)?;
    let (extra, binds) = audit_filters(action, resource_type);
    let sql = format!(
        "SELECT * FROM audit_events WHERE organization_id=?{extra} ORDER BY created_at DESC LIMIT 200"
    );
    let sql = crate::db::translate(&sql).into_owned();
    let mut query = sqlx::query_as::<_, AuditEvent>(&sql).bind(&ctx.organization_id);
    for bind in &binds {
        query = query.bind(bind);
    }
    Ok(query.fetch_all(pool).await?)
}

fn audit_filters(action: Option<&str>, resource_type: Option<&str>) -> (String, Vec<String>) {
    let mut sql = String::new();
    let mut binds = Vec::new();
    if let Some(action) = action.map(str::trim).filter(|value| !value.is_empty()) {
        sql.push_str(" AND action=?");
        binds.push(action.to_string());
    }
    if let Some(resource_type) = resource_type
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        sql.push_str(" AND resource_type=?");
        binds.push(resource_type.to_string());
    }
    (sql, binds)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateComment {
    pub body: String,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ModelCommentView {
    pub id: String,
    pub model_id: String,
    pub author_id: String,
    pub author_email: String,
    pub author_name: String,
    pub body: String,
    pub related_type: Option<String>,
    pub related_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityItem {
    pub kind: String,
    pub id: String,
    pub at: String,
    pub actor: Option<String>,
    pub author_id: Option<String>,
    pub summary: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub body: Option<String>,
}

pub async fn list_comments(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelCommentView>> {
    let _ = get_model(pool, ctx, model_id).await?;
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        crate::db::translate(
            "SELECT c.id, c.model_id, c.author_id, u.email, u.display_name, c.body,
                c.related_type, c.related_id, c.created_at, c.updated_at
         FROM model_comments c
         JOIN users u ON u.id = c.author_id
         WHERE c.model_id=? AND c.organization_id=?
         ORDER BY c.created_at DESC
         LIMIT 200",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                model_id,
                author_id,
                author_email,
                author_name,
                body,
                related_type,
                related_id,
                created_at,
                updated_at,
            )| ModelCommentView {
                id,
                model_id,
                author_id,
                author_email,
                author_name,
                body,
                related_type,
                related_id,
                created_at,
                updated_at,
            },
        )
        .collect())
}

pub async fn create_comment(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: CreateComment,
) -> AppResult<ModelCommentView> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let text = body.body.trim();
    if text.is_empty() {
        return Err(AppError::Validation("comment body is required".into()));
    }
    if text.len() > 8000 {
        return Err(AppError::Validation(
            "comment body must be at most 8000 characters".into(),
        ));
    }
    let raw_type = body
        .related_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase());
    let (related_type, related_id) =
        normalize_evidence_relation(raw_type.as_deref(), body.related_id.as_deref())?;
    if let (Some(related_type), Some(related_id)) = (&related_type, &related_id) {
        ensure_related_on_model(
            pool,
            &ctx.organization_id,
            model_id,
            related_type,
            related_id,
        )
        .await?;
    }
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO model_comments (id, organization_id, model_id, author_id, body, related_type, related_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&ctx.user_id)
    .bind(text)
    .bind(&related_type)
    .bind(&related_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "model_comment",
        Some(&id),
        "create",
        None,
        json!({"model_id": model_id}),
    )
    .await?;
    list_comments(pool, ctx, model_id)
        .await?
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(|| AppError::Internal("comment missing after insert".into()))
}

pub async fn delete_comment(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let row: Option<(String, String, String)> = sqlx::query_as(crate::db::translate(
        "SELECT model_id, author_id, organization_id FROM model_comments WHERE id=? AND organization_id=?",
    ).as_ref())
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((model_id, author_id, org_id)) = row else {
        return Err(AppError::NotFound("comment".into()));
    };
    let _ = get_model(pool, ctx, &model_id).await?;
    if author_id != ctx.user_id && !ctx.has(Permission::Admin) {
        return Err(AppError::Forbidden);
    }
    crate::sql!("DELETE FROM model_comments WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&org_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&org_id),
        Some(&ctx.user_id),
        "model_comment",
        Some(id),
        "delete",
        None,
        json!({"model_id": model_id}),
    )
    .await?;
    Ok(())
}

pub async fn list_model_activity(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ActivityItem>> {
    let _ = get_model(pool, ctx, model_id).await?;
    let comments = list_comments(pool, ctx, model_id).await?;
    let mut items: Vec<ActivityItem> = comments
        .into_iter()
        .map(|c| ActivityItem {
            kind: "comment".into(),
            id: c.id,
            at: c.created_at,
            actor: Some(format!("{} <{}>", c.author_name, c.author_email)),
            author_id: Some(c.author_id),
            summary: if let (Some(rt), Some(rid)) = (c.related_type.as_ref(), c.related_id.as_ref())
            {
                format!("Comment on {rt} {rid}")
            } else {
                "Comment".into()
            },
            resource_type: c.related_type,
            resource_id: c.related_id,
            body: Some(c.body),
        })
        .collect();

    // Model-scoped audits: direct resource or metadata carrying model_id.
    let like = format!("%\"model_id\":\"{model_id}\"%");
    #[allow(clippy::type_complexity)]
    let audits: Vec<(
        String,
        Option<String>,
        String,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(crate::db::translate(
        "SELECT a.id, u.display_name, a.resource_type, a.resource_id, a.action, a.created_at, a.metadata_json
         FROM audit_events a
         LEFT JOIN users u ON u.id = a.actor_id
         WHERE a.organization_id=?
           AND (a.resource_id=? OR a.metadata_json LIKE ?)
         ORDER BY a.created_at DESC
         LIMIT 100",
    ).as_ref())
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for (id, actor, resource_type, resource_id, action, created_at, _meta) in audits {
        items.push(ActivityItem {
            kind: "audit".into(),
            id,
            at: created_at,
            actor,
            author_id: None,
            summary: format!("{action} {resource_type}"),
            resource_type: Some(resource_type),
            resource_id,
            body: None,
        });
    }
    items.sort_by(|a, b| b.at.cmp(&a.at));
    items.truncate(200);
    Ok(items)
}

pub async fn list_model_audit(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    action: Option<&str>,
    resource_type: Option<&str>,
) -> AppResult<Vec<AuditEvent>> {
    let _ = get_model(pool, ctx, model_id).await?;
    let like = format!("%\"model_id\":\"{model_id}\"%");
    let (extra, binds) = audit_filters(action, resource_type);
    let sql = format!(
        "SELECT * FROM audit_events
         WHERE organization_id=?
           AND (resource_id=? OR metadata_json LIKE ?){extra}
         ORDER BY created_at DESC
         LIMIT 200"
    );
    let sql = crate::db::translate(&sql).into_owned();
    let mut query = sqlx::query_as::<_, AuditEvent>(&sql)
        .bind(&ctx.organization_id)
        .bind(model_id)
        .bind(&like);
    for bind in &binds {
        query = query.bind(bind);
    }
    Ok(query.fetch_all(pool).await?)
}

pub async fn list_rule_packs(pool: &DbPool) -> AppResult<Vec<crate::domain::RulePack>> {
    Ok(crate::sql_as!(
        crate::domain::RulePack,
        "SELECT id, organization_id, pack_id, name, version, status FROM rule_packs ORDER BY name",
    )
    .fetch_all(pool)
    .await?)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn audit(
    pool: &DbPool,
    org: Option<&str>,
    actor: Option<&str>,
    resource_type: &str,
    resource_id: Option<&str>,
    action: &str,
    ip: Option<String>,
    metadata: Value,
) -> AppResult<()> {
    crate::sql!(
        "INSERT INTO audit_events (id, organization_id, actor_id, resource_type, resource_id, action, ip, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(org)
    .bind(actor)
    .bind(resource_type)
    .bind(resource_id)
    .bind(action)
    .bind(ip)
    .bind(metadata.to_string())
    .bind(now())
    .execute(pool)
    .await?;
    Ok(())
}

async fn load_published_org_rules(
    pool: &DbPool,
    organization_id: &str,
) -> AppResult<Vec<crate::engines::rule::RuleDef>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT yaml_text FROM rule_versions
         WHERE organization_id=? AND status='published'
         ORDER BY pack_id, rule_id, version",
        )
        .as_ref(),
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;
    let mut rules = Vec::new();
    for (yaml,) in rows {
        match crate::engines::rule::parse_rule(&yaml) {
            Ok(rule) => rules.push(rule),
            Err(err) => {
                tracing::warn!(error = %err, "skipping unparsable published org rule");
            }
        }
    }
    Ok(rules)
}

pub fn spawn_workers(state: AppState) {
    tokio::spawn(async move {
        let worker_id = format!("w-{}", new_id());
        loop {
            match crate::jobs::claim(&state.pool, &worker_id).await {
                Ok(Some(job)) => {
                    state.jobs.emit(crate::jobs::JobEvent {
                        job_id: job.id.clone(),
                        status: "running".into(),
                        progress: 10,
                        message: format!("running {}", job.r#type),
                    });
                    let result = execute_job(&state, &job).await;
                    match result {
                        Ok(()) => {
                            let _ = crate::jobs::succeed(&state.pool, &job.id, json!({"ok": true}))
                                .await;
                            state.jobs.emit(crate::jobs::JobEvent {
                                job_id: job.id.clone(),
                                status: "succeeded".into(),
                                progress: 100,
                                message: "done".into(),
                            });
                        }
                        Err(err) => {
                            let _ = crate::jobs::fail(&state.pool, &job.id, &err.to_string()).await;
                            state.jobs.emit(crate::jobs::JobEvent {
                                job_id: job.id.clone(),
                                status: "failed".into(),
                                progress: 100,
                                message: err.to_string(),
                            });
                        }
                    }
                }
                Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(150)).await,
                Err(err) => {
                    tracing::error!(error = %err, "job claim failed");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    });
}

async fn execute_job(state: &AppState, job: &crate::domain::Job) -> AppResult<()> {
    let payload: Value = serde_json::from_str(&job.payload_json).unwrap_or(json!({}));
    match job.r#type.as_str() {
        "analysis" => {
            let model_id = payload["model_id"]
                .as_str()
                .ok_or_else(|| AppError::Internal("missing model_id".into()))?;
            let org_id = payload["organization_id"]
                .as_str()
                .ok_or_else(|| AppError::Internal("missing org".into()))?;
            let user_id = payload["user_id"].as_str().unwrap_or("system");
            let run_id = payload["analysis_run_id"]
                .as_str()
                .ok_or_else(|| AppError::Internal("missing run".into()))?;
            run_analysis_job(state, model_id, org_id, user_id, run_id).await?;
            Ok(())
        }
        "report" => Ok(()),
        other => Err(AppError::Internal(format!("unknown job type {other}"))),
    }
}

pub fn file_analyze(text: &str) -> AppResult<(Vec<ValidationIssue>, Vec<CandidateHit>)> {
    file_analyze_with_profile(text, None)
}

pub fn file_model(text: &str) -> AppResult<CanonicalModel> {
    Ok(parse_import_text(text)?.0)
}

pub fn file_export(text: &str, format: &str) -> AppResult<String> {
    let model = file_model(text)?;
    Ok(crate::engines::import::render_export(&model, format)
        .map_err(AppError::Validation)?
        .0)
}

pub fn file_analyze_with_profile(
    text: &str,
    profile: Option<&str>,
) -> AppResult<(Vec<ValidationIssue>, Vec<CandidateHit>)> {
    let (model, _) = crate::engines::import::parse_import(text).map_err(AppError::Validation)?;
    let issues = engines::validate(&model);
    if engines::validation::has_errors(&issues) {
        return Ok((issues, vec![]));
    }
    // A stored Analyze run selects rule packs from the model's modeling kit (profile), and an
    // exported file carries that kit. Unless the caller names a profile, run the packs of the
    // kit the file carries, so file analysis proposes the candidates the stored run would
    // record. A file without a kit, or with a null kit name, runs the full builtin pack.
    let file_profile = model
        .profile
        .as_ref()
        .and_then(|profile| profile.name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty());
    // Import stores the aliases `cloud-native` and `services` as `cloud` and `microservice`,
    // so a file that still carries an alias must select the same packs the imported model
    // would. An unknown name is left as written.
    let selected = profile.or(file_profile).map(|name| match name {
        "cloud-native" => "cloud",
        "services" => "microservice",
        other => other,
    });
    let hits = engines::analyze(&model, selected).map_err(AppError::Internal)?;
    // A stored Analyze run skips a rule that has an active rule exception on the model, and an
    // exported file carries those exceptions. Skip the same rules here, with the same active
    // check the file technical report uses to list exceptions, so file analysis proposes the
    // candidates the stored run would record.
    let excepted = file_active_exception_rule_ids(&model);
    let hits = hits
        .into_iter()
        .filter(|hit| !excepted.contains(hit.rule_id.as_str()))
        .collect();
    Ok((issues, hits))
}

/// Rule ids of the file's active rule exceptions, judged like the file technical report:
/// an expiry is normalized the way import stores it, and an unreadable one is read as written.
fn file_active_exception_rule_ids(model: &CanonicalModel) -> std::collections::HashSet<String> {
    let ts = now();
    model
        .security
        .as_ref()
        .and_then(|security| security.rule_exceptions.as_deref())
        .unwrap_or(&[])
        .iter()
        .filter(|row| {
            let checked = normalize_exception_expiry(row.expires_at.as_deref())
                .unwrap_or_else(|_| row.expires_at.clone());
            exception_is_active(checked.as_deref(), &ts)
        })
        .map(|row| row.rule_id.clone())
        .collect()
}

struct FileReportRows {
    threats: Vec<Threat>,
    scenarios: Vec<ThreatScenario>,
    risks: Vec<Risk>,
    controls: Vec<ControlImplementation>,
    findings: Vec<Finding>,
    evidence: Vec<Evidence>,
    remediations: Vec<RemediationTask>,
    candidates: Vec<ThreatCandidate>,
    verifications: Vec<report_engine::ReportVerification>,
    exceptions: Vec<report_engine::ReportException>,
    references: Vec<report_engine::ReportReference>,
    comments: Vec<report_engine::ReportComment>,
    requirements: Vec<SecurityRequirement>,
}

fn json_text(value: impl Serialize) -> String {
    serde_json::to_string(&value).unwrap_or_else(|_| "[]".into())
}

impl FileReportRows {
    fn from_model(model: &CanonicalModel) -> Self {
        let security = model.security.as_ref();
        let model_id = model.id.clone();
        let empty = String::new();
        Self {
            threats: security
                .map(|block| block.threats.as_slice())
                .unwrap_or(&[])
                .iter()
                .map(|row| Threat {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    candidate_id: row.candidate_id.clone(),
                    library_id: row.library_id.clone(),
                    title: row.title.clone(),
                    description: row.description.clone(),
                    status: row.status.clone(),
                    severity: row.severity.clone(),
                    stride: row.stride.clone(),
                    generated_by: row.generated_by.clone(),
                    confidence: None,
                    affected_element_ids_json: json_text(&row.affected_element_ids),
                    evidence_ids_json: "[]".into(),
                    taxonomy_json: json_text(&row.taxonomy),
                    created_by: None,
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
            scenarios: security
                .map(|block| block.scenarios.as_slice())
                .unwrap_or(&[])
                .iter()
                .map(|row| ThreatScenario {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    threat_id: row.threat_id.clone(),
                    title: row.title.clone(),
                    description: row.description.clone(),
                    actor: row.actor.clone(),
                    created_at: empty.clone(),
                })
                .collect(),
            risks: security
                .map(|block| block.risks.as_slice())
                .unwrap_or(&[])
                .iter()
                .map(|row| Risk {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    threat_id: row.threat_id.clone(),
                    scenario_id: row.scenario_id.clone(),
                    title: row.title.clone(),
                    status: row.status.clone(),
                    // A file's risk rows become the same shape the database uses, so a file-backed
                    // model reads through the identical code path. A row with no readable
                    // breakdown keeps its method and score and shows an empty one.
                    scoring_method: row
                        .calculated_breakdown
                        .as_ref()
                        .map(|breakdown| breakdown.method().as_str().to_string())
                        .unwrap_or_else(|| row.scoring_method.clone()),
                    calculated_breakdown_json: row
                        .calculated_breakdown
                        .as_ref()
                        .and_then(|breakdown| serde_json::to_string(breakdown).ok())
                        .unwrap_or_else(|| "null".into()),
                    calculated_score: row.calculated_score,
                    override_breakdown_json: row
                        .override_breakdown
                        .as_ref()
                        .and_then(|breakdown| serde_json::to_string(breakdown).ok()),
                    override_score: row.override_score,
                    final_score: row.final_score,
                    override_reason: row.override_reason.clone(),
                    overridden_by: None,
                    overridden_at: None,
                    override_direction: None,
                    // An export carries the total a re-scored risk was first recorded with, and
                    // import stores it, so the stored technical report of the imported model names
                    // it. Read the same history here, deriving the first method the way import
                    // does (from the original breakdown when the file has one), so the file
                    // technical report names the same first total.
                    original_scoring_method: row
                        .original_breakdown
                        .as_ref()
                        .map(|breakdown| breakdown.method().as_str().to_string())
                        .or_else(|| row.original_scoring_method.clone()),
                    original_breakdown_json: row
                        .original_breakdown
                        .as_ref()
                        .and_then(|breakdown| serde_json::to_string(breakdown).ok()),
                    original_score: row.original_score,
                    rescored_by: row.rescored_by.clone(),
                    rescored_at: row.rescored_at.clone(),
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
            controls: security
                .map(|block| block.controls.as_slice())
                .unwrap_or(&[])
                .iter()
                .map(|row| ControlImplementation {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    control_id: row.control_id.clone(),
                    threat_id: row.threat_ids.first().cloned(),
                    status: row.status.clone(),
                    owner: row.owner.clone(),
                    notes: row.notes.clone(),
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
            findings: security
                .and_then(|block| block.findings.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| Finding {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    threat_id: row.threat_id.clone(),
                    risk_id: row.risk_id.clone(),
                    title: row.title.clone(),
                    status: row.status.clone(),
                    severity: row.severity.clone(),
                    source: row.source.clone(),
                    fingerprint: row.fingerprint.clone(),
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
            evidence: security
                .and_then(|block| block.evidence.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| Evidence {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    kind: row.kind.clone(),
                    title: row.title.clone(),
                    body: row.body.clone(),
                    url: row.url.clone(),
                    storage_ref: None,
                    related_type: row.related_type.clone(),
                    related_id: row.related_id.clone(),
                    created_by: empty.clone(),
                    created_at: empty.clone(),
                })
                .collect(),
            remediations: security
                .and_then(|block| block.remediations.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| RemediationTask {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    finding_id: row.finding_id.clone(),
                    title: row.title.clone(),
                    status: row.status.clone(),
                    assignee: row.assignee.clone(),
                    due_at: row.due_at.clone(),
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
            candidates: security
                .and_then(|block| block.candidates.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| ThreatCandidate {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    analysis_run_id: None,
                    rule_id: row.rule_id.clone(),
                    rule_version: row.rule_version.clone(),
                    rule_pack_version: row.rule_pack_version.clone(),
                    library_id: row.library_id.clone(),
                    fingerprint: row.fingerprint.clone(),
                    title: row.title.clone(),
                    // An expired suppression is pending review again, as it is in the workspace.
                    status: if row.status == "suppressed" && {
                        let now = now();
                        suppression_has_expired(
                            row.suppression_expires_at.as_deref(),
                            &now[..10],
                            &now,
                        )
                    } {
                        "candidate".to_string()
                    } else {
                        row.status.clone()
                    },
                    severity: row.severity.clone(),
                    confidence: row.confidence,
                    generated_by: row.generated_by.clone(),
                    affected_element_ids_json: json_text(&row.affected_element_ids),
                    evidence_json: json_text(&row.evidence),
                    recommendations_json: json_text(&row.recommendations),
                    explanation_json: json_text(&row.explanation),
                    suppression_reason: row.suppression_reason.clone(),
                    suppression_expires_at: row.suppression_expires_at.clone(),
                    reviewed_by: None,
                    reviewed_at: None,
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                    taxonomy_json: json_text(&row.taxonomy),
                    assignee: row.assignee.clone(),
                })
                .collect(),
            // The stored technical report reads verifications newest first and prints the first
            // one it finds for a control, so it shows the latest verification. An export lists
            // verifications oldest first, so read the file's list newest first too; otherwise a
            // control verified again would show its earlier result in the file report.
            verifications: security
                .and_then(|block| block.verifications.as_deref())
                .unwrap_or(&[])
                .iter()
                .rev()
                .map(|row| report_engine::ReportVerification {
                    implementation_id: row.implementation_id.clone(),
                    result: row.result.clone(),
                    notes: row.notes.clone(),
                })
                .collect(),
            // The stored technical report lists only active rule exceptions, because an expired
            // one no longer skips its rule. Apply the same rule here so a report rendered from
            // a file agrees with the report rendered from the stored model.
            exceptions: security
                .and_then(|block| block.rule_exceptions.as_deref())
                .unwrap_or(&[])
                .iter()
                .filter(|row| {
                    let checked = normalize_exception_expiry(row.expires_at.as_deref())
                        .unwrap_or_else(|_| row.expires_at.clone());
                    exception_is_active(checked.as_deref(), &now())
                })
                .map(|row| report_engine::ReportException {
                    rule_id: row.rule_id.clone(),
                    reason: row.reason.clone(),
                    expires_at: row.expires_at.clone(),
                })
                .collect(),
            references: security
                .and_then(|block| block.references.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| report_engine::ReportReference {
                    title: row.title.clone(),
                    url: row.url.clone(),
                    related_type: row.related_type.clone(),
                })
                .collect(),
            comments: security
                .and_then(|block| block.comments.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| report_engine::ReportComment {
                    author: row.author_id.clone(),
                    body: row.body.clone(),
                    related_type: row.related_type.clone(),
                })
                .collect(),
            // A file carries what the export wrote: the statement, the status, and how it was
            // verified. The links travel as ids and stay out of the report line.
            requirements: security
                .and_then(|block| block.requirements.as_deref())
                .unwrap_or(&[])
                .iter()
                .map(|row| SecurityRequirement {
                    id: row.id.clone(),
                    organization_id: empty.clone(),
                    model_id: model_id.clone(),
                    code: row.code.clone(),
                    title: row.title.clone(),
                    statement: row.statement.clone(),
                    rationale: row.rationale.clone(),
                    status: row.status.clone(),
                    priority: row.priority.clone(),
                    threat_id: row.threat_id.clone(),
                    control_implementation_id: row.control_implementation_id.clone(),
                    element_ids_json: json_text(&row.element_ids),
                    verification_method: row.verification_method.clone(),
                    verification_procedure: row.verification_procedure.clone(),
                    verified_by: None,
                    verified_at: None,
                    created_by: empty.clone(),
                    created_at: empty.clone(),
                    updated_at: empty.clone(),
                })
                .collect(),
        }
    }
}

/// The release gate for a file-based model: the same default policy the report prints and the
/// publish transition enforces, answered without a database. Band information lives on the risk
/// model, which a file does not carry, so scores are read against the built-in DREAD ladder.
/// The release policy a canonical model file carries: the model's own policy when the file
/// records one, otherwise the platform defaults (a file written before 2.0.24, or a model
/// that stores no policy).
pub fn file_gate_policy(text: &str) -> AppResult<gate_engine::GatePolicy> {
    let model = file_model(text)?;
    Ok(model
        .gate_policy
        .flatten()
        .unwrap_or_else(gate_engine::GatePolicy::default))
}

/// The risk model definition a canonical model file carries, or the built-in DREAD ladder
/// when the file has none.
fn file_risk_def(model: &crate::canonical::CanonicalModel) -> risk_engine::RiskModelDef {
    model.risk_model.clone().unwrap_or_default()
}

pub fn file_gate(
    text: &str,
    policy: &gate_engine::GatePolicy,
) -> AppResult<gate_engine::GateDecision> {
    policy.validate().map_err(AppError::Validation)?;
    let model = file_model(text)?;
    let rows = FileReportRows::from_model(&model);
    // The file carries the risk model the source organization reads bands from, so the file
    // gate bands scores the way the stored model's gate does. A file without it (written before
    // 2.0.28) is read against the built-in DREAD ladder.
    let def = file_risk_def(&model);
    let risks: Vec<gate_engine::GateRisk> = rows
        .risks
        .iter()
        .map(|risk| gate_engine::GateRisk {
            id: risk.id.clone(),
            title: risk.title.clone(),
            status: risk.status.clone(),
            final_score: risk.final_score,
            level: risk_engine::risk_level(&def, risk.final_score),
            accept_expires_at: model.latest_accept_expires_at(&risk.id),
        })
        .collect();
    let findings: Vec<gate_engine::GateFinding> = rows
        .findings
        .iter()
        .map(|finding| gate_engine::GateFinding {
            id: finding.id.clone(),
            title: finding.title.clone(),
            status: finding.status.clone(),
            severity: finding.severity.clone(),
        })
        .collect();
    let controls: Vec<gate_engine::GateControl> = rows
        .controls
        .iter()
        .map(|control| gate_engine::GateControl {
            id: control.id.clone(),
            control_id: control.control_id.clone(),
            status: control.status.clone(),
        })
        .collect();
    let candidates: Vec<gate_engine::GateCandidate> = rows
        .candidates
        .iter()
        .map(|candidate| gate_engine::GateCandidate {
            id: candidate.id.clone(),
            title: candidate.title.clone(),
            status: candidate.status.clone(),
            severity: candidate.severity.clone(),
            suppression_expires_at: candidate.suppression_expires_at.clone(),
        })
        .collect();
    let gate_now = now();
    Ok(gate_engine::evaluate_with_candidates(
        policy,
        &risks,
        &findings,
        &controls,
        &candidates,
        &gate_now[..10],
        &gate_now,
    ))
}

/// The risk model label a technical report rendered from a file names. The label the file
/// carries (`risk_model_version`, written since 2.0.29) is used as is. A file written by 2.0.28
/// carries the definition but no label, so the label names the definition's method rather than
/// claiming DREAD for a matrix or CVSS model. A file with no risk model at all (written before
/// 2.0.28) may have come from an organization on any model, so it names none: `n/a`.
fn file_risk_model_label(model: &crate::canonical::CanonicalModel) -> String {
    if let Some(label) = model
        .risk_model_version
        .as_deref()
        .map(str::trim)
        .filter(|label| !label.is_empty())
    {
        return label.to_string();
    }
    match &model.risk_model {
        Some(def) => match def.method {
            risk_engine::RiskMethod::Dread => "DREAD".to_string(),
            risk_engine::RiskMethod::Cvss31 => "CVSS v3.1".to_string(),
            risk_engine::RiskMethod::Matrix => "Likelihood x Impact".to_string(),
        },
        None => "n/a".to_string(),
    }
}

pub fn file_report(text: &str, kind: &str) -> AppResult<String> {
    let model = file_model(text)?;
    let rows = FileReportRows::from_model(&model);
    // An exported file carries the model's release policy, so the executive report rendered
    // from it states the same bar and posture as the stored model's executive report.
    // The executive report rendered from a file is judged the way the file gate judges
    // the file: from the policy the file carries, or the platform defaults, and against the
    // risk model ladder the file carries. Handing the decision over keeps the report from
    // falling back to the built-in DREAD ladder.
    let file_policy = model
        .gate_policy
        .clone()
        .flatten()
        .unwrap_or_else(gate_engine::GatePolicy::default);
    let file_gate_decision = Some(file_gate(text, &file_policy)?);
    let file_risk_model = file_risk_def(&model);
    let file_risk_model_version = file_risk_model_label(&model);
    // The Analysis section names the latest run the file carries (written since 2.0.38). A file
    // without the field — never analyzed, or written before 2.0.38 — keeps n/a, matching the
    // stored report of a model that has never been analyzed. Do not infer a run from candidates
    // or the modeling kit: those can disagree with the latest analysis.
    let file_analysis_id = model.analysis.as_ref().map(|analysis| analysis.id.as_str());
    let file_rule_pack_version = model
        .analysis
        .as_ref()
        .map(|analysis| analysis.rule_pack_version.as_str())
        .unwrap_or("n/a");
    match kind.trim() {
        "executive" => report_engine::render_executive(
            &model,
            &rows.threats,
            &rows.risks,
            &rows.controls,
            &rows.candidates,
            &rows.evidence,
            &rows.findings,
            &rows.remediations,
            file_analysis_id,
            file_rule_pack_version,
            report_engine::ReportFormat::Markdown,
            None,
            file_gate_decision.as_ref(),
            Some(&file_risk_model),
        ),
        "technical" => report_engine::render_technical(
            &model,
            &rows.threats,
            &rows.risks,
            &rows.controls,
            &rows.findings,
            &rows.evidence,
            &rows.remediations,
            &rows.candidates,
            file_analysis_id,
            file_rule_pack_version,
            &file_risk_model_version,
            report_engine::ReportFormat::Markdown,
            None,
            // The stored technical report cites each control's catalog evidence requirement
            // (`required: ...`). The built-in catalog is the same for every organization, so
            // the file report cites it too instead of leaving the requirement out.
            &crate::seed::builtin_control_evidence_catalog(),
            &rows.verifications,
            &rows.scenarios,
            &rows.exceptions,
            &rows.references,
            &rows.comments,
            &rows.requirements,
        ),
        other => Err(AppError::Validation(format!(
            "unsupported report kind: {other}"
        ))),
    }
}

#[cfg(test)]
mod file_report_tests {
    use super::file_report;

    #[test]
    fn file_report_lists_security_findings_and_risks() {
        let yaml = r#"
schema_version: "1.0"
id: tm-file
name: File report
elements: []
flows: []
boundaries: []
security:
  findings:
    - id: f1
      title: Query built from user input
      status: open
      severity: high
      source: sarif
  risks:
    - id: r1
      title: Gateway exposure
      status: open
      final_score: 16
"#;
        let executive = file_report(yaml, "executive").expect("executive");
        assert!(executive.contains("## Findings"), "{executive}");
        assert!(
            executive.contains("Query built from user input — high, open, source sarif"),
            "{executive}"
        );
        assert!(
            executive.contains("Gateway exposure (score 16, medium)"),
            "{executive}"
        );
        let technical = file_report(yaml, "technical").expect("technical");
        assert!(technical.contains("## Findings"), "{technical}");
        assert!(technical.contains("- Rule Pack: n/a"), "{technical}");
        assert!(technical.contains("- Analysis Run: n/a"), "{technical}");
        assert!(
            executive.contains("analysis n/a / packs n/a"),
            "{executive}"
        );
        assert!(
            technical.contains("Query built from user input — high, open, source sarif"),
            "{technical}"
        );
        assert!(
            technical.contains("Gateway exposure score=16 status=open"),
            "{technical}"
        );
    }

    #[test]
    fn file_report_names_the_total_a_rescored_risk_was_first_scored_with() {
        // An export carries the first total of a re-scored risk, and the stored technical
        // report names it. The file technical report must name the same first total.
        let yaml = r#"
schema_version: "1.0"
id: tm-file-rescore
name: File report rescore
elements: []
flows: []
boundaries: []
security:
  risks:
    - id: r-rescored
      title: Insider abuse
      status: open
      scoring_method: cvss_31
      calculated_score: 98
      final_score: 98
      original_scoring_method: dread
      original_score: 30
    - id: r-breakdown
      title: Token replay
      status: open
      scoring_method: dread
      calculated_score: 18
      final_score: 18
      original_breakdown:
        method: dread
        factors:
          - {factor: damage, value: 2}
          - {factor: reproducibility, value: 2}
          - {factor: exploitability, value: 2}
          - {factor: affected_users, value: 2}
          - {factor: discoverability, value: 2}
      original_score: 10
    - id: r-first
      title: Gateway exposure
      status: open
      scoring_method: dread
      calculated_score: 16
      final_score: 16
"#;
        let technical = file_report(yaml, "technical").expect("technical");
        assert!(
            technical.contains("Insider abuse score=9.8 status=open (first scored dread 30)"),
            "{technical}"
        );
        assert!(
            technical.contains("Token replay score=18 status=open (first scored dread 10)"),
            "{technical}"
        );
        let gateway = technical
            .lines()
            .find(|line| line.contains("Gateway exposure"))
            .expect("gateway risk line");
        assert!(!gateway.contains("first scored"), "{technical}");
    }

    #[test]
    fn file_report_shows_the_latest_control_verification() {
        // An export lists verifications oldest first. The stored technical report reads them
        // newest first, so the file report must show the later result too.
        let yaml = r#"
schema_version: "1.0"
id: tm-file-verifications
name: File report verifications
elements: []
flows: []
boundaries: []
security:
  threats: []
  scenarios: []
  risks: []
  controls:
    - id: ci-1
      control_id: AC-1
      status: verified
    - id: ci-2
      control_id: AC-2
      status: implemented
  verifications:
    - id: v-1
      implementation_id: ci-1
      result: fail
      notes: first check failed
    - id: v-2
      implementation_id: ci-2
      result: pass
      notes: only check
    - id: v-3
      implementation_id: ci-1
      result: pass
      notes: retest passed
"#;
        let technical = file_report(yaml, "technical").expect("technical");
        let section = technical
            .split("## Controls and Verification")
            .nth(1)
            .expect("controls section")
            .split(
                "
## ",
            )
            .next()
            .unwrap_or("");
        assert!(
            section.contains("AC-1 (verified) — verification pass: retest passed"),
            "{technical}"
        );
        assert!(!section.contains("first check failed"), "{technical}");
        assert!(
            section.contains("AC-2 (implemented) — verification pass: only check"),
            "{technical}"
        );
    }

    #[test]
    fn file_report_lists_only_active_rule_exceptions() {
        let yaml = r#"
schema_version: "1.0"
id: tm-file-exceptions
name: File report exceptions
elements: []
flows: []
boundaries: []
security:
  rule_exceptions:
    - id: ex-active
      rule_id: RULE-ACTIVE
      reason: active exception reason
      expires_at: "2099-01-01"
    - id: ex-expired
      rule_id: RULE-EXPIRED
      reason: expired exception reason
      expires_at: "2020-01-01"
    - id: ex-expired-stamp
      rule_id: RULE-EXPIRED-STAMP
      reason: expired timestamp reason
      expires_at: "2020-01-01T00:00:00+08:00"
    - id: ex-active-stamp
      rule_id: RULE-ACTIVE-STAMP
      reason: active timestamp reason
      expires_at: "2099-01-01T00:00:00Z"
    - id: ex-never
      rule_id: RULE-NEVER
      reason: never expires reason
"#;
        let technical = file_report(yaml, "technical").expect("technical");
        let section = technical
            .split("## Rule exceptions")
            .nth(1)
            .expect("rule exceptions section")
            .split(
                "
## ",
            )
            .next()
            .unwrap_or("");
        assert!(
            section.contains("RULE-ACTIVE — active exception reason (expires 2099-01-01)"),
            "{technical}"
        );
        assert!(
            section.contains("RULE-ACTIVE-STAMP — active timestamp reason"),
            "{technical}"
        );
        assert!(
            section.contains("RULE-NEVER — never expires reason"),
            "{technical}"
        );
        assert!(!section.contains("RULE-EXPIRED"), "{technical}");
    }
}
