use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use utoipa::ToSchema;

use crate::auth::{generate_session_token, hash_password, hash_token};
use crate::canonical::CanonicalModel;
use crate::domain::{
    ApiToken, Dashboard, Finding, ModelRevision, ModelSnapshot, ModelTemplate, Permission,
    RemediationTask, RiskModel, Role, Team, TenantCtx, User,
};
use crate::engines::risk::RiskModelDef;
use crate::error::{AppError, AppResult};
use crate::ids::{new_id, now};

use super::{audit, get_model, get_model_for, import_model, load_auth_user, on_project};

#[derive(Debug, Deserialize, ToSchema)]
pub struct InviteUser {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub role: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTeam {
    pub name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddTeamMember {
    pub user_id: String,
    pub role_id: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateToken {
    pub name: String,
    pub scopes: Option<Vec<String>>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedToken {
    pub token: String,
    pub record: ApiToken,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSnapshot {
    pub name: String,
    pub revision_id: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TransitionModel {
    pub status: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRemediation {
    pub finding_id: String,
    pub title: String,
    pub assignee: Option<String>,
    pub due_at: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchRemediation {
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub due_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevisionDiff {
    pub from_revision: i64,
    pub to_revision: i64,
    pub added_elements: Vec<String>,
    pub removed_elements: Vec<String>,
}

pub async fn dashboard(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Dashboard> {
    ctx.require(Permission::ProjectRead)?;
    let org = &ctx.organization_id;
    let projects = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE organization_id=?")
        .bind(org)
        .fetch_one(pool)
        .await?;
    let models = sqlx::query_scalar("SELECT COUNT(*) FROM threat_models WHERE organization_id=?")
        .bind(org)
        .fetch_one(pool)
        .await?;
    let open_candidates = sqlx::query_scalar(
        "SELECT COUNT(*) FROM threat_candidates WHERE organization_id=? AND status='candidate'",
    )
    .bind(org)
    .fetch_one(pool)
    .await?;
    let open_risks =
        sqlx::query_scalar("SELECT COUNT(*) FROM risks WHERE organization_id=? AND status='open'")
            .bind(org)
            .fetch_one(pool)
            .await?;
    let open_findings = sqlx::query_scalar(
        "SELECT COUNT(*) FROM findings WHERE organization_id=? AND status='open'",
    )
    .bind(org)
    .fetch_one(pool)
    .await?;
    let open_remediation = sqlx::query_scalar(
        "SELECT COUNT(*) FROM remediation_tasks WHERE organization_id=? AND status='open'",
    )
    .bind(org)
    .fetch_one(pool)
    .await?;
    Ok(Dashboard {
        projects,
        models,
        open_candidates,
        open_risks,
        open_findings,
        open_remediation,
    })
}

pub async fn list_findings_inbox(
    pool: &SqlitePool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::FindingInboxItem>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(sqlx::query_as(
        "SELECT f.id, f.organization_id, f.model_id, f.threat_id, f.risk_id, f.title, f.status, f.severity, f.source,
                f.created_at, f.updated_at,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name,
                (SELECT COUNT(*) FROM remediation_tasks r
                 WHERE r.finding_id = f.id AND r.organization_id = f.organization_id AND r.status = 'open') AS open_remediation
         FROM findings f
         JOIN threat_models tm ON tm.id = f.model_id AND tm.organization_id = f.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = f.organization_id
         WHERE f.organization_id = ?
         ORDER BY f.updated_at DESC",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_remediation_inbox(
    pool: &SqlitePool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::RemediationInboxItem>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(sqlx::query_as(
        "SELECT r.id, r.organization_id, r.finding_id, r.title, r.status, r.assignee, r.due_at, r.created_at, r.updated_at,
                f.title AS finding_title, f.model_id AS model_id,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name
         FROM remediation_tasks r
         JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
         JOIN threat_models tm ON tm.id = f.model_id AND tm.organization_id = r.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = r.organization_id
         WHERE r.organization_id = ?
         ORDER BY r.updated_at DESC",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_users(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<User>> {
    ctx.require(Permission::Admin)?;
    Ok(sqlx::query_as::<_, User>(
        "SELECT id, organization_id, email, display_name, role_id, status, created_at, updated_at
         FROM users WHERE organization_id=? ORDER BY created_at",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn invite_user(pool: &SqlitePool, ctx: &TenantCtx, req: InviteUser) -> AppResult<User> {
    ctx.require(Permission::Admin)?;
    let role_name = req.role.unwrap_or_else(|| "member".into());
    let role_id: String = sqlx::query_scalar(
        "SELECT id FROM roles WHERE name=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(&role_name)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::Validation(format!("unknown role {role_name}")))?;
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO users (id, organization_id, email, display_name, password_hash, role_id, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.email.trim())
    .bind(&req.display_name)
    .bind(hash_password(&req.password)?)
    .bind(&role_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "user",
        Some(&id),
        "invite",
        None,
        json!({"email": req.email}),
    )
    .await?;
    sqlx::query_as::<_, User>(
        "SELECT id, organization_id, email, display_name, role_id, status, created_at, updated_at FROM users WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn list_teams(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<Team>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(
        sqlx::query_as::<_, Team>("SELECT * FROM teams WHERE organization_id=? ORDER BY name")
            .bind(&ctx.organization_id)
            .fetch_all(pool)
            .await?,
    )
}

pub async fn create_team(pool: &SqlitePool, ctx: &TenantCtx, req: CreateTeam) -> AppResult<Team> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    sqlx::query("INSERT INTO teams (id, organization_id, name, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(req.name.trim())
        .bind(&ts)
        .execute(pool)
        .await?;
    sqlx::query_as::<_, Team>("SELECT * FROM teams WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
}

pub async fn add_team_member(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    team_id: &str,
    req: AddTeamMember,
) -> AppResult<()> {
    ctx.require(Permission::Admin)?;
    let team: Option<Team> = sqlx::query_as("SELECT * FROM teams WHERE id=? AND organization_id=?")
        .bind(team_id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?;
    let _ = team.ok_or_else(|| AppError::NotFound("team".into()))?;
    let role_id = req.role_id.unwrap_or_else(|| "role-member".into());
    sqlx::query("INSERT OR REPLACE INTO team_members (team_id, user_id, role_id) VALUES (?, ?, ?)")
        .bind(team_id)
        .bind(&req.user_id)
        .bind(role_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_tokens(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<ApiToken>> {
    Ok(sqlx::query_as::<_, ApiToken>(
        "SELECT id, organization_id, user_id, name, scopes_json, expires_at, last_used_at, created_at
         FROM api_tokens WHERE organization_id=? AND user_id=? ORDER BY created_at DESC",
    )
    .bind(&ctx.organization_id)
    .bind(&ctx.user_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_token(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    req: CreateToken,
) -> AppResult<CreatedToken> {
    let raw = format!("tm_{}", generate_session_token());
    let id = new_id();
    let ts = now();
    let scopes = serde_json::to_string(&req.scopes.unwrap_or_else(|| vec!["*".into()]))?;
    sqlx::query(
        "INSERT INTO api_tokens (id, organization_id, user_id, name, token_hash, scopes_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&ctx.user_id)
    .bind(&req.name)
    .bind(hash_token(&raw))
    .bind(&scopes)
    .bind(&req.expires_at)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "api_token",
        Some(&id),
        "create",
        None,
        json!({"name": req.name}),
    )
    .await?;
    let record = sqlx::query_as::<_, ApiToken>(
        "SELECT id, organization_id, user_id, name, scopes_json, expires_at, last_used_at, created_at FROM api_tokens WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await?;
    Ok(CreatedToken { token: raw, record })
}

pub async fn revoke_token(pool: &SqlitePool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let result =
        sqlx::query("DELETE FROM api_tokens WHERE id=? AND organization_id=? AND user_id=?")
            .bind(id)
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("api token".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "api_token",
        Some(id),
        "revoke",
        None,
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn list_revisions(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelRevision>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as::<_, ModelRevision>(
        "SELECT id, organization_id, model_id, revision_number, summary, created_by, created_at
         FROM model_revisions WHERE model_id=? AND organization_id=? ORDER BY revision_number DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_snapshots(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelSnapshot>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as::<_, ModelSnapshot>(
        "SELECT * FROM model_snapshots WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_snapshot(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
    req: CreateSnapshot,
) -> AppResult<ModelSnapshot> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let revision_id = if let Some(id) = req.revision_id {
        id
    } else {
        sqlx::query_scalar::<_, String>(
            "SELECT id FROM model_revisions WHERE model_id=? AND organization_id=? ORDER BY revision_number DESC LIMIT 1",
        )
        .bind(model_id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::Validation("save architecture before creating a snapshot".into()))?
    };
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO model_snapshots (id, organization_id, model_id, revision_id, name, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&revision_id)
    .bind(req.name.trim())
    .bind(&ctx.user_id)
    .bind(&ts)
    .execute(pool)
    .await?;
    sqlx::query_as::<_, ModelSnapshot>(
        "SELECT * FROM model_snapshots WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn restore_snapshot(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    snapshot_id: &str,
) -> AppResult<crate::domain::Architecture> {
    let snap: ModelSnapshot =
        sqlx::query_as("SELECT * FROM model_snapshots WHERE id=? AND organization_id=?")
            .bind(snapshot_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("snapshot".into()))?;
    let _ = get_model_for(pool, ctx, &snap.model_id, Permission::ModelWrite).await?;
    let yaml: String = sqlx::query_scalar(
        "SELECT snapshot_json FROM model_revisions WHERE id=? AND organization_id=?",
    )
    .bind(&snap.revision_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("revision".into()))?;
    import_model(pool, ctx, &snap.model_id, &yaml).await
}

pub async fn diff_revisions(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
    from_id: &str,
    to_id: &str,
) -> AppResult<RevisionDiff> {
    let _ = get_model(pool, ctx, model_id).await?;
    let from = load_revision(pool, ctx, from_id).await?;
    let to = load_revision(pool, ctx, to_id).await?;
    let from_ids: Vec<String> = from.elements.iter().map(|e| e.id.clone()).collect();
    let to_ids: Vec<String> = to.elements.iter().map(|e| e.id.clone()).collect();
    let added = to_ids
        .iter()
        .filter(|id| !from_ids.contains(id))
        .cloned()
        .collect();
    let removed = from_ids
        .iter()
        .filter(|id| !to_ids.contains(id))
        .cloned()
        .collect();
    Ok(RevisionDiff {
        from_revision: from_revision_number(pool, from_id).await?,
        to_revision: from_revision_number(pool, to_id).await?,
        added_elements: added,
        removed_elements: removed,
    })
}

async fn from_revision_number(pool: &SqlitePool, id: &str) -> AppResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT revision_number FROM model_revisions WHERE id=?")
            .bind(id)
            .fetch_one(pool)
            .await?,
    )
}

async fn load_revision(pool: &SqlitePool, ctx: &TenantCtx, id: &str) -> AppResult<CanonicalModel> {
    let json: String = sqlx::query_scalar(
        "SELECT snapshot_json FROM model_revisions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("revision".into()))?;
    Ok(CanonicalModel::from_json(&json)?)
}

pub async fn transition_model(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
    req: TransitionModel,
) -> AppResult<crate::domain::ThreatModel> {
    let current = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let next = req.status.as_str();
    let allowed = matches!(
        (current.status.as_str(), next),
        ("draft", "in_review")
            | ("in_review", "approved")
            | ("in_review", "draft")
            | ("approved", "published")
            | ("approved", "in_review")
            | ("published", "archived")
            | ("archived", "draft")
    );
    if !allowed {
        return Err(AppError::Validation(format!(
            "cannot transition {} to {next}",
            current.status
        )));
    }
    sqlx::query("UPDATE threat_models SET status=?, updated_at=? WHERE id=? AND organization_id=?")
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
        json!({"from": current.status, "to": next}),
    )
    .await?;
    get_model(pool, ctx, model_id).await
}

pub async fn list_remediation(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<RemediationTask>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as::<_, RemediationTask>(
        "SELECT r.* FROM remediation_tasks r
         JOIN findings f ON f.id = r.finding_id
         WHERE f.model_id=? AND r.organization_id=? ORDER BY r.created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_remediation(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
    req: CreateRemediation,
) -> AppResult<RemediationTask> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let finding: Finding =
        sqlx::query_as("SELECT * FROM findings WHERE id=? AND model_id=? AND organization_id=?")
            .bind(&req.finding_id)
            .bind(model_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO remediation_tasks (id, organization_id, finding_id, title, status, assignee, due_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&finding.id)
    .bind(&req.title)
    .bind(&req.assignee)
    .bind(&req.due_at)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    sqlx::query_as::<_, RemediationTask>(
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_remediation(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    id: &str,
    req: PatchRemediation,
) -> AppResult<RemediationTask> {
    let current: RemediationTask =
        sqlx::query_as("SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?")
            .bind(id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::NotFound("remediation task".into()))?;
    let model_id: String = sqlx::query_scalar(
        "SELECT f.model_id FROM findings f WHERE f.id=? AND f.organization_id=?",
    )
    .bind(&current.finding_id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await?;
    let _ = get_model_for(pool, ctx, &model_id, Permission::ModelWrite).await?;
    let status = if let Some(status) = req.status.as_deref() {
        let normalized = status.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "open" | "in_progress" | "done" | "cancelled" => normalized,
            _ => {
                return Err(AppError::Validation(
                    "remediation status must be open, in_progress, done, or cancelled".into(),
                ))
            }
        }
    } else {
        current.status
    };
    let assignee = match req.assignee {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value.trim().to_string()),
        None => current.assignee,
    };
    let due_at = match req.due_at {
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(value.trim().to_string()),
        None => current.due_at,
    };
    sqlx::query(
        "UPDATE remediation_tasks SET status=?, assignee=?, due_at=?, updated_at=? WHERE id=? AND organization_id=?",
    )
    .bind(status)
    .bind(assignee)
    .bind(due_at)
    .bind(now())
    .bind(id)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    sqlx::query_as::<_, RemediationTask>(
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn list_libraries(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<Value>> {
    ctx.require(Permission::ModelRead)?;
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT library_id, name, severity, stride, taxonomy_json FROM threat_library_items
         WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(library_id, name, severity, stride, taxonomy_json)| {
            let taxonomy: Value =
                serde_json::from_str(&taxonomy_json).unwrap_or_else(|_| json!([]));
            json!({
                "library_id": library_id,
                "name": name,
                "severity": severity,
                "stride": stride,
                "taxonomy": taxonomy,
            })
        })
        .collect())
}

pub async fn list_control_catalog(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<Value>> {
    ctx.require(Permission::ModelRead)?;
    let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT control_id, name, description, taxonomy_json FROM controls
         WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(control_id, name, description, taxonomy_json)| {
            let taxonomy: Value =
                serde_json::from_str(&taxonomy_json).unwrap_or_else(|_| json!([]));
            json!({
                "control_id": control_id,
                "name": name,
                "description": description,
                "taxonomy": taxonomy,
            })
        })
        .collect())
}

pub async fn list_taxonomy(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    scheme: Option<&str>,
) -> AppResult<Vec<crate::domain::TaxonomyItem>> {
    ctx.require(Permission::ModelRead)?;
    if let Some(scheme) = scheme.filter(|s| !s.trim().is_empty()) {
        return Ok(sqlx::query_as::<_, crate::domain::TaxonomyItem>(
            "SELECT * FROM taxonomy_items
             WHERE scheme=? AND (organization_id IS NULL OR organization_id=?)
             ORDER BY scheme, key",
        )
        .bind(scheme.trim())
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?);
    }
    Ok(sqlx::query_as::<_, crate::domain::TaxonomyItem>(
        "SELECT * FROM taxonomy_items
         WHERE organization_id IS NULL OR organization_id=?
         ORDER BY scheme, key",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SearchHit {
    pub kind: String,
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub model_id: Option<String>,
    pub project_id: Option<String>,
    pub href: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SearchResponse {
    pub query: String,
    pub hits: Vec<SearchHit>,
}

pub async fn search(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    query: &str,
) -> AppResult<SearchResponse> {
    ctx.require(Permission::ProjectRead)?;
    let q = query.trim();
    if q.len() < 2 {
        return Err(AppError::Validation(
            "search query must be at least 2 characters".into(),
        ));
    }
    let pattern = format!("%{}%", q.to_ascii_lowercase());
    let mut hits = Vec::new();

    let projects: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, name FROM projects
         WHERE organization_id=? AND lower(name) LIKE ?
         ORDER BY name LIMIT 8",
    )
    .bind(&ctx.organization_id)
    .bind(&pattern)
    .fetch_all(pool)
    .await?;
    for (id, name) in projects {
        hits.push(SearchHit {
            kind: "project".into(),
            id: id.clone(),
            title: name,
            subtitle: None,
            model_id: None,
            project_id: Some(id),
            href: "/projects".into(),
        });
    }

    let models: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT m.id, m.name, m.project_id, p.name FROM threat_models m
         JOIN projects p ON p.id = m.project_id
         WHERE m.organization_id=? AND (lower(m.name) LIKE ? OR lower(COALESCE(m.description,'')) LIKE ?)
         ORDER BY m.name LIMIT 8",
    )
    .bind(&ctx.organization_id)
    .bind(&pattern)
    .bind(&pattern)
    .fetch_all(pool)
    .await?;
    for (id, name, project_id, project_name) in models {
        hits.push(SearchHit {
            kind: "threat_model".into(),
            id: id.clone(),
            title: name,
            subtitle: Some(project_name),
            model_id: Some(id.clone()),
            project_id: Some(project_id),
            href: format!("/models/{id}"),
        });
    }

    let threats: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, title, model_id, severity FROM threats
         WHERE organization_id=? AND (lower(title) LIKE ? OR lower(COALESCE(description,'')) LIKE ? OR lower(taxonomy_json) LIKE ?)
         ORDER BY updated_at DESC LIMIT 10",
    )
    .bind(&ctx.organization_id)
    .bind(&pattern)
    .bind(&pattern)
    .bind(&pattern)
    .fetch_all(pool)
    .await?;
    for (id, title, model_id, severity) in threats {
        hits.push(SearchHit {
            kind: "threat".into(),
            id: id.clone(),
            title,
            subtitle: severity,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=threats"),
        });
    }

    let findings: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, title, model_id, status FROM findings
         WHERE organization_id=? AND lower(title) LIKE ?
         ORDER BY updated_at DESC LIMIT 8",
    )
    .bind(&ctx.organization_id)
    .bind(&pattern)
    .fetch_all(pool)
    .await?;
    for (id, title, model_id, status) in findings {
        hits.push(SearchHit {
            kind: "finding".into(),
            id,
            title,
            subtitle: Some(status),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=findings"),
        });
    }

    let library: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT library_id, name, severity FROM threat_library_items
         WHERE (organization_id IS NULL OR organization_id=?)
           AND (lower(name) LIKE ? OR lower(taxonomy_json) LIKE ?)
         ORDER BY name LIMIT 8",
    )
    .bind(&ctx.organization_id)
    .bind(&pattern)
    .bind(&pattern)
    .fetch_all(pool)
    .await?;
    for (library_id, name, severity) in library {
        hits.push(SearchHit {
            kind: "library".into(),
            id: library_id,
            title: name,
            subtitle: Some(severity),
            model_id: None,
            project_id: None,
            href: "/projects".into(),
        });
    }

    Ok(SearchResponse {
        query: q.to_string(),
        hits,
    })
}

pub async fn list_templates(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<ModelTemplate>> {
    ctx.require(Permission::ModelRead)?;
    Ok(sqlx::query_as::<_, ModelTemplate>(
        "SELECT * FROM model_templates WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub fn list_plugins() -> Vec<crate::plugin::PluginManifest> {
    crate::plugin::installed()
}

pub async fn ctx_from_api_token(pool: &SqlitePool, token: &str) -> AppResult<TenantCtx> {
    let token_hash = hash_token(token);
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT user_id, organization_id, expires_at FROM api_tokens WHERE token_hash=?",
    )
    .bind(&token_hash)
    .fetch_optional(pool)
    .await?;
    let Some((user_id, org_id, expires_at)) = row else {
        return Err(AppError::Unauthorized);
    };
    if expires_at
        .as_deref()
        .is_some_and(|exp| exp < now().as_str())
    {
        return Err(AppError::Unauthorized);
    }
    sqlx::query("UPDATE api_tokens SET last_used_at=? WHERE token_hash=?")
        .bind(now())
        .bind(&token_hash)
        .execute(pool)
        .await?;
    let user = load_auth_user(pool, &user_id).await?;
    if user.organization_id != org_id {
        return Err(AppError::Unauthorized);
    }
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

pub async fn list_reports(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<crate::domain::Report>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as(
        "SELECT * FROM reports WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub fn seed_template_yaml() -> &'static str {
    include_str!("../../examples/example-threat-model.yaml")
}

pub async fn ensure_builtin_template(pool: &SqlitePool) -> AppResult<()> {
    let ts = now();
    sqlx::query(
        "INSERT OR IGNORE INTO model_templates (id, organization_id, name, description, profile, architecture_json, created_at)
         VALUES ('tmpl-rest-api', NULL, 'REST API', 'Example internet-facing API with a data store', 'web-api', ?, ?)",
    )
    .bind(seed_template_yaml())
    .bind(ts)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn apply_template(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    model_id: &str,
    template_id: &str,
) -> AppResult<crate::domain::Architecture> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let tmpl: ModelTemplate = sqlx::query_as(
        "SELECT * FROM model_templates WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(template_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("template".into()))?;
    if let Some(profile) = &tmpl.profile {
        sqlx::query(
            "UPDATE threat_models SET profile=?, updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(profile)
        .bind(now())
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    import_model(pool, ctx, model_id, &tmpl.architecture_json).await
}

pub async fn default_risk_def(pool: &SqlitePool, organization_id: &str) -> AppResult<RiskModelDef> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT definition_json FROM risk_models
         WHERE is_default=1 AND (organization_id IS NULL OR organization_id=?)
         ORDER BY organization_id DESC LIMIT 1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(json.map(|j| RiskModelDef::parse(&j)).unwrap_or_default())
}

pub async fn list_roles(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<Role>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(sqlx::query_as::<_, Role>(
        "SELECT * FROM roles WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRole {
    pub name: String,
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

pub async fn create_role(pool: &SqlitePool, ctx: &TenantCtx, req: CreateRole) -> AppResult<Role> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, description, is_system, created_at)
         VALUES (?, ?, ?, ?, 0, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.name.trim())
    .bind(&req.description)
    .bind(&ts)
    .execute(pool)
    .await?;
    for key in &req.permissions {
        sqlx::query(
            "INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
        )
        .bind(&id)
        .bind(key)
        .execute(pool)
        .await?;
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "role",
        Some(&id),
        "create",
        None,
        json!({"name": req.name, "permissions": req.permissions}),
    )
    .await?;
    sqlx::query_as::<_, Role>("SELECT * FROM roles WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
}

pub fn list_permissions(ctx: &TenantCtx) -> AppResult<Vec<Value>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(Permission::all_keys()
        .iter()
        .map(|(key, description)| json!({"key": key, "description": description}))
        .collect())
}

pub async fn list_risk_models(pool: &SqlitePool, ctx: &TenantCtx) -> AppResult<Vec<RiskModel>> {
    ctx.require(Permission::ModelRead)?;
    Ok(sqlx::query_as::<_, RiskModel>(
        "SELECT * FROM risk_models WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRiskModel {
    pub name: String,
    pub version: Option<String>,
    pub definition: Value,
    pub is_default: Option<bool>,
}

pub async fn create_risk_model(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    req: CreateRiskModel,
) -> AppResult<RiskModel> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    let definition = serde_json::to_string(&req.definition)?;
    let _ = RiskModelDef::parse(&definition);
    let is_default = req.is_default.unwrap_or(false);
    if is_default {
        sqlx::query("UPDATE risk_models SET is_default=0 WHERE organization_id=?")
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    sqlx::query(
        "INSERT INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.name.trim())
    .bind(req.version.unwrap_or_else(|| "1.0.0".into()))
    .bind(&definition)
    .bind(if is_default { 1 } else { 0 })
    .bind(&ts)
    .execute(pool)
    .await?;
    sqlx::query_as::<_, RiskModel>("SELECT * FROM risk_models WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
}

pub async fn list_project_members(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    project_id: &str,
) -> AppResult<Vec<crate::domain::ProjectMemberView>> {
    on_project(pool, ctx, project_id, Permission::ProjectRead).await?;
    let project: Option<(String,)> =
        sqlx::query_as("SELECT id FROM projects WHERE id=? AND organization_id=?")
            .bind(project_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    Ok(sqlx::query_as(
        "SELECT pm.project_id, pm.user_id, pm.role_id,
                u.email AS email, u.display_name AS display_name, r.name AS role_name
         FROM project_members pm
         JOIN users u ON u.id = pm.user_id AND u.organization_id = ?
         JOIN roles r ON r.id = pm.role_id
         WHERE pm.project_id = ?
         ORDER BY u.email",
    )
    .bind(&ctx.organization_id)
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddProjectMember {
    pub user_id: String,
    pub role_id: String,
}

pub async fn add_project_member(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    project_id: &str,
    req: AddProjectMember,
) -> AppResult<crate::domain::ProjectMemberView> {
    on_project(pool, ctx, project_id, Permission::Admin).await?;
    let project: Option<(String,)> =
        sqlx::query_as("SELECT id FROM projects WHERE id=? AND organization_id=?")
            .bind(project_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    let user: Option<(String,)> =
        sqlx::query_as("SELECT id FROM users WHERE id=? AND organization_id=?")
            .bind(&req.user_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    let _ = user.ok_or_else(|| AppError::NotFound("user".into()))?;
    let role: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM roles WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(&req.role_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = role.ok_or_else(|| AppError::NotFound("role".into()))?;
    sqlx::query(
        "INSERT OR REPLACE INTO project_members (project_id, user_id, role_id) VALUES (?, ?, ?)",
    )
    .bind(project_id)
    .bind(&req.user_id)
    .bind(&req.role_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "project_member",
        Some(project_id),
        "grant",
        None,
        json!({"user_id": req.user_id, "role_id": req.role_id}),
    )
    .await?;
    list_project_members(pool, ctx, project_id)
        .await?
        .into_iter()
        .find(|m| m.user_id == req.user_id)
        .ok_or_else(|| AppError::Internal("project member missing after grant".into()))
}

pub async fn remove_project_member(
    pool: &SqlitePool,
    ctx: &TenantCtx,
    project_id: &str,
    user_id: &str,
) -> AppResult<()> {
    on_project(pool, ctx, project_id, Permission::Admin).await?;
    let project: Option<(String,)> =
        sqlx::query_as("SELECT id FROM projects WHERE id=? AND organization_id=?")
            .bind(project_id)
            .bind(&ctx.organization_id)
            .fetch_optional(pool)
            .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    let result = sqlx::query(
        "DELETE FROM project_members WHERE project_id=? AND user_id=?",
    )
    .bind(project_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("project member".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "project_member",
        Some(project_id),
        "revoke",
        None,
        json!({"user_id": user_id}),
    )
    .await?;
    Ok(())
}
