use crate::db::DbPool;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::auth::{generate_session_token, hash_password, hash_token};
use crate::canonical::CanonicalModel;
use crate::domain::{
    ApiToken, AttackCatalogMeta, Dashboard, Finding, ModelRevision, ModelSnapshot, ModelTemplate,
    OrganizationSettings, Permission, RemediationTask, ReportTemplate, RiskModel, Role, Team,
    TeamMemberView, TenantCtx, User,
};
use crate::engines::attack::{embedded_slim_json, load_embedded_slim, SlimAttackCatalog};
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
    /// Compare scope: architecture plus domain summaries when present in snapshots.
    pub scope: String,
    pub note: String,
    pub elements: crate::canonical::EntityDiff,
    pub flows: crate::canonical::EntityDiff,
    pub boundaries: crate::canonical::EntityDiff,
    pub threats: crate::canonical::EntityDiff,
    pub risks: crate::canonical::EntityDiff,
    pub candidates: crate::canonical::EntityDiff,
    pub controls: crate::canonical::EntityDiff,
    pub findings: crate::canonical::EntityDiff,
    pub remediations: crate::canonical::EntityDiff,
    pub assets: crate::canonical::EntityDiff,
    pub data: crate::canonical::EntityDiff,
    pub comments: crate::canonical::EntityDiff,
    pub references: crate::canonical::EntityDiff,
    pub rule_exceptions: crate::canonical::EntityDiff,
    pub treatments: crate::canonical::EntityDiff,
    pub verifications: crate::canonical::EntityDiff,
    pub evidence: crate::canonical::EntityDiff,
    /// Backward-compatible flat element id lists (same as `elements.added` / `elements.removed` ids).
    pub added_elements: Vec<String>,
    pub removed_elements: Vec<String>,
}

fn model_visibility_sql(column: &str) -> String {
    format!(
        "{column} IN (
            SELECT scoped.id FROM threat_models scoped
            WHERE scoped.organization_id = ?
              AND (
                EXISTS (
                    SELECT 1 FROM project_members pm
                    JOIN role_permissions rp ON rp.role_id = pm.role_id
                    JOIN permissions perm ON perm.id = rp.permission_id
                    WHERE pm.project_id = scoped.project_id AND pm.user_id = ?
                      AND (perm.key = 'model.read' OR perm.key = 'admin.*')
                )
                OR EXISTS (
                    SELECT 1 FROM threat_model_members mm
                    JOIN role_permissions mm_rp ON mm_rp.role_id = mm.role_id
                    JOIN permissions mm_perm ON mm_perm.id = mm_rp.permission_id
                    WHERE mm.model_id = scoped.id AND mm.user_id = ?
                      AND (mm_perm.key = 'model.read' OR mm_perm.key = 'admin.*')
                )
              )
        )"
    )
}

fn project_visibility_sql(column: &str) -> String {
    format!(
        "{column} IN (
            SELECT visible_project.id FROM projects visible_project
            WHERE visible_project.organization_id = ?
              AND (
                EXISTS (
                    SELECT 1 FROM project_members pm
                    JOIN role_permissions rp ON rp.role_id = pm.role_id
                    JOIN permissions perm ON perm.id = rp.permission_id
                    WHERE pm.project_id = visible_project.id AND pm.user_id = ?
                      AND (perm.key = 'project.read' OR perm.key = 'model.read' OR perm.key = 'admin.*')
                )
                OR EXISTS (
                    SELECT 1 FROM threat_models tm
                    JOIN threat_model_members mm ON mm.model_id = tm.id
                    JOIN role_permissions mm_rp ON mm_rp.role_id = mm.role_id
                    JOIN permissions mm_perm ON mm_perm.id = mm_rp.permission_id
                    WHERE tm.project_id = visible_project.id
                      AND tm.organization_id = visible_project.organization_id
                      AND mm.user_id = ?
                      AND (mm_perm.key = 'model.read' OR mm_perm.key = 'admin.*')
                )
              )
        )"
    )
}

pub async fn dashboard(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Dashboard> {
    let org = &ctx.organization_id;
    let user = &ctx.user_id;
    let projects: i64 = if ctx.has(Permission::ProjectRead) {
        crate::sql_scalar!("SELECT COUNT(*) FROM projects WHERE organization_id=?")
            .bind(org)
            .fetch_one(pool)
            .await?
    } else {
        let sql = format!(
            "SELECT COUNT(*) FROM projects WHERE organization_id=? AND {}",
            project_visibility_sql("id")
        );
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(org)
            .bind(user)
            .bind(user)
            .fetch_one(pool)
            .await?
    };
    let models: i64 = if ctx.has(Permission::ModelRead) {
        crate::sql_scalar!("SELECT COUNT(*) FROM threat_models WHERE organization_id=?")
            .bind(org)
            .fetch_one(pool)
            .await?
    } else {
        let sql = format!(
            "SELECT COUNT(*) FROM threat_models WHERE organization_id=? AND {}",
            model_visibility_sql("id")
        );
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(org)
            .bind(user)
            .bind(user)
            .fetch_one(pool)
            .await?
    };
    // A suppression past its expiry is pending review again, so it counts like any other
    // candidate still waiting for a decision.
    let pending = super::pending_candidate_sql("");
    let now = crate::ids::now();
    let today = now[..10].to_string();
    let open_candidates: i64 = if ctx.has(Permission::ModelRead) {
        let sql =
            format!("SELECT COUNT(*) FROM threat_candidates WHERE organization_id=? AND {pending}");
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(&today)
            .bind(&now)
            .fetch_one(pool)
            .await?
    } else {
        let sql = format!(
            "SELECT COUNT(*) FROM threat_candidates WHERE organization_id=? AND {pending} AND {}",
            model_visibility_sql("model_id")
        );
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(&today)
            .bind(&now)
            .bind(org)
            .bind(user)
            .bind(user)
            .fetch_one(pool)
            .await?
    };
    // Match the Risks inbox and release gate: an accepted risk whose latest review date
    // has passed is open work again, so Projects work hints cannot under-count the queue.
    let open_risks: i64 = if ctx.has(Permission::ModelRead) {
        crate::sql_scalar!(
            "SELECT COUNT(*) FROM risks r WHERE r.organization_id=? AND (
               r.status NOT IN ('mitigated', 'verified', 'accepted', 'false_positive', 'rejected')
               OR (
                 r.status = 'accepted'
                 AND (
                   SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                    WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                    ORDER BY t.created_at DESC, t.id DESC LIMIT 1
                 ) < ?
               )
             )"
        )
        .bind(org)
        .bind(&today)
        .fetch_one(pool)
        .await?
    } else {
        let sql = format!(
            "SELECT COUNT(*) FROM risks r WHERE r.organization_id=? AND (
               r.status NOT IN ('mitigated', 'verified', 'accepted', 'false_positive', 'rejected')
               OR (
                 r.status = 'accepted'
                 AND (
                   SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                    WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                    ORDER BY t.created_at DESC, t.id DESC LIMIT 1
                 ) < ?
               )
             ) AND {}",
            model_visibility_sql("r.model_id")
        );
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(&today)
            .bind(org)
            .bind(user)
            .bind(user)
            .fetch_one(pool)
            .await?
    };
    // Match the release gate: in_progress findings are unfinished work, not settled.
    let open_findings = count_scoped(
        pool,
        ctx,
        "SELECT COUNT(*) FROM findings WHERE organization_id=? AND status IN ('open', 'in_progress')",
        "model_id",
    )
    .await?;
    let open_controls = count_scoped(
        pool,
        ctx,
        "SELECT COUNT(*) FROM control_implementations WHERE organization_id=? AND status NOT IN ('verified', 'not_applicable')",
        "model_id",
    )
    .await?;
    let open_remediation: i64 = if ctx.has(Permission::ModelRead) {
        crate::sql_scalar!(
            "SELECT COUNT(*) FROM remediation_tasks WHERE organization_id=? AND status IN ('open', 'in_progress')",
        )
        .bind(org)
        .fetch_one(pool)
        .await?
    } else {
        let sql = format!(
            "SELECT COUNT(*) FROM remediation_tasks r
             JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
             WHERE r.organization_id=? AND r.status IN ('open', 'in_progress') AND {}",
            model_visibility_sql("f.model_id")
        );
        crate::sql_scalar!(&sql)
            .bind(org)
            .bind(org)
            .bind(user)
            .bind(user)
            .fetch_one(pool)
            .await?
    };
    Ok(Dashboard {
        projects,
        models,
        open_candidates,
        open_risks,
        open_findings,
        open_controls,
        open_remediation,
    })
}

async fn count_scoped(
    pool: &DbPool,
    ctx: &TenantCtx,
    sql: &str,
    model_column: &str,
) -> AppResult<i64> {
    if ctx.has(Permission::ModelRead) {
        return Ok(crate::sql_scalar!(sql)
            .bind(&ctx.organization_id)
            .fetch_one(pool)
            .await?);
    }
    let scoped = format!("{sql} AND {}", model_visibility_sql(model_column));
    Ok(crate::sql_scalar!(&scoped)
        .bind(&ctx.organization_id)
        .bind(&ctx.organization_id)
        .bind(&ctx.user_id)
        .bind(&ctx.user_id)
        .fetch_one(pool)
        .await?)
}

pub async fn list_findings_inbox(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::FindingInboxItem>> {
    let mut sql = String::from(
        "SELECT f.id, f.organization_id, f.model_id, f.threat_id, f.risk_id, f.title, f.status, f.severity, f.source,
                f.created_at, f.updated_at,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name,
                (SELECT COUNT(*) FROM remediation_tasks r
                 WHERE r.finding_id = f.id AND r.organization_id = f.organization_id
                   AND r.status IN ('open', 'in_progress')) AS open_remediation
         FROM findings f
         JOIN threat_models tm ON tm.id = f.model_id AND tm.organization_id = f.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = f.organization_id
         WHERE f.organization_id = ?",
    );
    let scoped = !ctx.has(Permission::ModelRead);
    if scoped {
        sql.push_str(" AND ");
        sql.push_str(&model_visibility_sql("f.model_id"));
    }
    sql.push_str(" ORDER BY f.updated_at DESC");
    let sql = crate::db::translate(&sql).into_owned();
    let mut query =
        sqlx::query_as::<_, crate::domain::FindingInboxItem>(&sql).bind(&ctx.organization_id);
    if scoped {
        query = query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    Ok(query.fetch_all(pool).await?)
}

pub async fn list_candidates_inbox(
    pool: &DbPool,
    ctx: &TenantCtx,
    assignee: Option<&str>,
) -> AppResult<Vec<crate::domain::CandidateInboxItem>> {
    let assignee = assignee.map(str::trim).filter(|value| !value.is_empty());
    let mut sql = String::from(
        "SELECT c.id, c.organization_id, c.model_id, c.title, c.severity, c.rule_id,
                CASE WHEN c.status = 'suppressed' THEN 'candidate' ELSE c.status END AS status, c.assignee,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name,
                c.updated_at
         FROM threat_candidates c
         JOIN threat_models tm ON tm.id = c.model_id AND tm.organization_id = c.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = c.organization_id
         WHERE c.organization_id = ? AND ",
    );
    sql.push_str(&super::pending_candidate_sql("c"));
    let scoped = !ctx.has(Permission::ModelRead);
    if scoped {
        sql.push_str(" AND ");
        sql.push_str(&model_visibility_sql("c.model_id"));
    }
    if assignee.is_some() {
        sql.push_str(" AND c.assignee = ?");
    }
    sql.push_str(" ORDER BY c.updated_at DESC");
    let sql = crate::db::translate(&sql).into_owned();
    let now = crate::ids::now();
    let today = now[..10].to_string();
    let mut query = sqlx::query_as::<_, crate::domain::CandidateInboxItem>(&sql)
        .bind(&ctx.organization_id)
        .bind(&today)
        .bind(&now);
    if scoped {
        query = query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    if let Some(assignee) = assignee {
        query = query.bind(assignee);
    }
    Ok(query.fetch_all(pool).await?)
}

pub async fn list_controls_inbox(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::ControlInboxItem>> {
    let mut sql = String::from(
        "SELECT c.id, c.organization_id, c.model_id, c.control_id, c.threat_id, c.status, c.owner,
                c.updated_at, tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name
         FROM control_implementations c
         JOIN threat_models tm ON tm.id = c.model_id AND tm.organization_id = c.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = c.organization_id
         WHERE c.organization_id = ?
           AND c.status NOT IN ('verified', 'not_applicable')",
    );
    let scoped = !ctx.has(Permission::ModelRead);
    if scoped {
        sql.push_str(" AND ");
        sql.push_str(&model_visibility_sql("c.model_id"));
    }
    sql.push_str(" ORDER BY c.updated_at DESC");
    let sql = crate::db::translate(&sql).into_owned();
    let mut query =
        sqlx::query_as::<_, crate::domain::ControlInboxItem>(&sql).bind(&ctx.organization_id);
    if scoped {
        query = query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    Ok(query.fetch_all(pool).await?)
}

pub async fn list_risks_inbox(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::RiskInboxItem>> {
    // Open work plus accepted risks whose latest recorded acceptance review date has passed.
    // The release gate already treats those as blockers; the inbox must list them too so the
    // Findings Center Risks queue matches the gate to-do list.
    let today = crate::ids::now()[..10].to_string();
    let mut sql = String::from(
        "SELECT r.id, r.organization_id, r.model_id, r.threat_id, r.scenario_id, r.title, r.status,
                r.scoring_method, r.final_score, r.updated_at,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name,
                (SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1) AS accept_expires_at
         FROM risks r
         JOIN threat_models tm ON tm.id = r.model_id AND tm.organization_id = r.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = r.organization_id
         WHERE r.organization_id = ?
           AND (
             r.status NOT IN ('mitigated', 'verified', 'accepted', 'false_positive', 'rejected')
             OR (
               r.status = 'accepted'
               AND (
                 SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1
               ) < ?
             )
           )",
    );
    let scoped = !ctx.has(Permission::ModelRead);
    if scoped {
        sql.push_str(" AND ");
        sql.push_str(&model_visibility_sql("r.model_id"));
    }
    sql.push_str(" ORDER BY r.updated_at DESC");
    let sql = crate::db::translate(&sql).into_owned();
    let mut query = sqlx::query_as::<_, crate::domain::RiskInboxItem>(&sql)
        .bind(&ctx.organization_id)
        .bind(&today);
    if scoped {
        query = query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    Ok(query.fetch_all(pool).await?)
}

/// Unfinished remediation only: `open` and `in_progress`. Done/cancelled tasks drop off the
/// Findings Center queue the same way settled controls leave the Controls queue.
pub async fn list_remediation_inbox(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::RemediationInboxItem>> {
    let mut sql = String::from(
        "SELECT r.id, r.organization_id, r.finding_id, r.title, r.status, r.assignee, r.due_at, r.created_at, r.updated_at,
                f.title AS finding_title, f.model_id AS model_id,
                tm.name AS model_name, tm.project_id AS project_id, p.name AS project_name
         FROM remediation_tasks r
         JOIN findings f ON f.id = r.finding_id AND f.organization_id = r.organization_id
         JOIN threat_models tm ON tm.id = f.model_id AND tm.organization_id = r.organization_id
         JOIN projects p ON p.id = tm.project_id AND p.organization_id = r.organization_id
         WHERE r.organization_id = ?
           AND r.status IN ('open', 'in_progress')",
    );
    let scoped = !ctx.has(Permission::ModelRead);
    if scoped {
        sql.push_str(" AND ");
        sql.push_str(&model_visibility_sql("f.model_id"));
    }
    sql.push_str(" ORDER BY r.updated_at DESC");
    let sql = crate::db::translate(&sql).into_owned();
    let mut query =
        sqlx::query_as::<_, crate::domain::RemediationInboxItem>(&sql).bind(&ctx.organization_id);
    if scoped {
        query = query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    Ok(query.fetch_all(pool).await?)
}

pub async fn list_users(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<User>> {
    ctx.require(Permission::Admin)?;
    Ok(crate::sql_as!(User,
        "SELECT id, organization_id, email, display_name, role_id, status, email_verified_at, created_at, updated_at
         FROM users WHERE organization_id=? ORDER BY created_at",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn invite_user(pool: &DbPool, ctx: &TenantCtx, req: InviteUser) -> AppResult<User> {
    ctx.require(Permission::Admin)?;
    let role_name = req.role.unwrap_or_else(|| "member".into());
    let role_id: String = crate::sql_scalar!(
        "SELECT id FROM roles WHERE name=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(&role_name)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::Validation(format!("unknown role {role_name}")))?;
    let id = new_id();
    let ts = now();
    crate::sql!(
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
    crate::sql_as!(User,
        "SELECT id, organization_id, email, display_name, role_id, status, email_verified_at, created_at, updated_at FROM users WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn list_teams(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<Team>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(crate::sql_as!(
        Team,
        "SELECT * FROM teams WHERE organization_id=? ORDER BY name"
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_team(pool: &DbPool, ctx: &TenantCtx, req: CreateTeam) -> AppResult<Team> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    crate::sql!("INSERT INTO teams (id, organization_id, name, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(req.name.trim())
        .bind(&ts)
        .execute(pool)
        .await?;
    crate::sql_as!(Team, "SELECT * FROM teams WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
}

/// Add a colleague to a team roster. Teams grant nothing, so this only records membership; the
/// member's permissions keep coming from their organization role and any project/model override.
pub async fn add_team_member(
    pool: &DbPool,
    ctx: &TenantCtx,
    team_id: &str,
    req: AddTeamMember,
) -> AppResult<TeamMemberView> {
    ctx.require(Permission::Admin)?;
    let team: Option<Team> = sqlx::query_as(
        crate::db::translate("SELECT * FROM teams WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(team_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = team.ok_or_else(|| AppError::NotFound("team".into()))?;
    // The member must belong to this organization: the `users` foreign key alone would accept a
    // user from any tenant, and the roster is readable back.
    let user: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM users WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(&req.user_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = user.ok_or_else(|| AppError::NotFound("user".into()))?;

    let inserted = crate::sql!(
        "INSERT INTO team_members (team_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING"
    )
    .bind(team_id)
    .bind(&req.user_id)
    .execute(pool)
    .await?;
    if inserted.rows_affected() > 0 {
        audit(
            pool,
            Some(&ctx.organization_id),
            Some(&ctx.user_id),
            "team_member",
            Some(team_id),
            "grant",
            None,
            json!({"user_id": req.user_id}),
        )
        .await?;
    }
    list_team_members(pool, ctx, team_id)
        .await?
        .into_iter()
        .find(|member| member.user_id == req.user_id)
        .ok_or_else(|| AppError::Internal("team member missing after add".into()))
}

pub async fn list_team_members(
    pool: &DbPool,
    ctx: &TenantCtx,
    team_id: &str,
) -> AppResult<Vec<TeamMemberView>> {
    ctx.require(Permission::Admin)?;
    let team: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM teams WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(team_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = team.ok_or_else(|| AppError::NotFound("team".into()))?;
    Ok(sqlx::query_as(
        crate::db::translate(
            "SELECT tm.team_id, tm.user_id, u.email AS email, u.display_name AS display_name
         FROM team_members tm
         JOIN users u ON u.id = tm.user_id AND u.organization_id = ?
         WHERE tm.team_id = ?
         ORDER BY u.email",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(team_id)
    .fetch_all(pool)
    .await?)
}

pub async fn remove_team_member(
    pool: &DbPool,
    ctx: &TenantCtx,
    team_id: &str,
    user_id: &str,
) -> AppResult<()> {
    ctx.require(Permission::Admin)?;
    let team: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM teams WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(team_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = team.ok_or_else(|| AppError::NotFound("team".into()))?;
    let result = crate::sql!("DELETE FROM team_members WHERE team_id=? AND user_id=?")
        .bind(team_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("team member".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "team_member",
        Some(team_id),
        "revoke",
        None,
        json!({"user_id": user_id}),
    )
    .await?;
    Ok(())
}

pub async fn list_tokens(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<ApiToken>> {
    Ok(crate::sql_as!(ApiToken,
        "SELECT id, organization_id, user_id, name, scopes_json, expires_at, last_used_at, created_at
         FROM api_tokens WHERE organization_id=? AND user_id=? ORDER BY created_at DESC",
    )
    .bind(&ctx.organization_id)
    .bind(&ctx.user_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_token(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateToken,
) -> AppResult<CreatedToken> {
    let raw = format!("tf_{}", generate_session_token());
    let id = new_id();
    let ts = now();
    let scopes = serde_json::to_string(&req.scopes.unwrap_or_else(|| vec!["*".into()]))?;
    crate::sql!(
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
    let record = crate::sql_as!(ApiToken,
        "SELECT id, organization_id, user_id, name, scopes_json, expires_at, last_used_at, created_at FROM api_tokens WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await?;
    Ok(CreatedToken { token: raw, record })
}

pub async fn revoke_token(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let result =
        crate::sql!("DELETE FROM api_tokens WHERE id=? AND organization_id=? AND user_id=?")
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
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelRevision>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        ModelRevision,
        "SELECT id, organization_id, model_id, revision_number, summary, created_by, created_at
         FROM model_revisions WHERE model_id=? AND organization_id=? ORDER BY revision_number DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn list_snapshots(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<ModelSnapshot>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(ModelSnapshot,
        "SELECT * FROM model_snapshots WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn create_snapshot(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    req: CreateSnapshot,
) -> AppResult<ModelSnapshot> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let revision_id = if let Some(id) = req.revision_id {
        id
    } else {
        // Capture current workspace (architecture + domain) as a fresh revision.
        super::record_model_revision(pool, ctx, model_id, "named snapshot").await?
    };
    let id = new_id();
    let ts = now();
    crate::sql!(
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
    crate::sql_as!(
        ModelSnapshot,
        "SELECT * FROM model_snapshots WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn restore_snapshot(
    pool: &DbPool,
    ctx: &TenantCtx,
    snapshot_id: &str,
) -> AppResult<crate::domain::Architecture> {
    let snap: ModelSnapshot = sqlx::query_as(
        crate::db::translate("SELECT * FROM model_snapshots WHERE id=? AND organization_id=?")
            .as_ref(),
    )
    .bind(snapshot_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("snapshot".into()))?;
    let _ = get_model_for(pool, ctx, &snap.model_id, Permission::ModelWrite).await?;
    let yaml: String = crate::sql_scalar!(
        "SELECT snapshot_json FROM model_revisions WHERE id=? AND organization_id=?",
    )
    .bind(&snap.revision_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("revision".into()))?;
    import_model(pool, ctx, &snap.model_id, &yaml, true).await
}

pub async fn diff_revisions(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    from_id: &str,
    to_id: &str,
) -> AppResult<RevisionDiff> {
    let _ = get_model(pool, ctx, model_id).await?;
    let from = load_revision(pool, ctx, from_id).await?;
    let to = load_revision(pool, ctx, to_id).await?;
    let arch = from.diff_architecture(&to);
    let added: Vec<String> = arch.elements.added.iter().map(|e| e.id.clone()).collect();
    let removed: Vec<String> = arch.elements.removed.iter().map(|e| e.id.clone()).collect();
    let has_domain = !from.threats.is_empty()
        || !from.risks.is_empty()
        || !from.candidates.is_empty()
        || !from.controls.is_empty()
        || !from.findings.is_empty()
        || !from.remediations.is_empty()
        || !to.threats.is_empty()
        || !to.risks.is_empty()
        || !to.candidates.is_empty()
        || !to.controls.is_empty()
        || !to.findings.is_empty()
        || !to.remediations.is_empty();
    let note = if has_domain {
        "Compare covers CanonicalModel architecture, inventory (assets, data), review records (comments, references, rule exceptions, treatments, verifications, evidence), and domain summaries (threats, risks, candidates, controls, findings, remediations). Older architecture-only revisions show empty domain sections.".into()
    } else {
        "Compare covers CanonicalModel architecture and inventory (assets, data). These revisions have no domain object summaries (architecture-only snapshots).".into()
    };
    Ok(RevisionDiff {
        from_revision: from_revision_number(pool, from_id).await?,
        to_revision: from_revision_number(pool, to_id).await?,
        scope: if has_domain {
            "architecture+domain".into()
        } else {
            "architecture".into()
        },
        note,
        elements: arch.elements,
        flows: arch.flows,
        boundaries: arch.boundaries,
        threats: arch.threats,
        risks: arch.risks,
        candidates: arch.candidates,
        controls: arch.controls,
        findings: arch.findings,
        remediations: arch.remediations,
        assets: arch.assets,
        data: arch.data,
        comments: arch.comments,
        references: arch.references,
        rule_exceptions: arch.rule_exceptions,
        treatments: arch.treatments,
        verifications: arch.verifications,
        evidence: arch.evidence,
        added_elements: added,
        removed_elements: removed,
    })
}

async fn from_revision_number(pool: &DbPool, id: &str) -> AppResult<i64> {
    Ok(
        crate::sql_scalar!("SELECT revision_number FROM model_revisions WHERE id=?")
            .bind(id)
            .fetch_one(pool)
            .await?,
    )
}

async fn load_revision(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<CanonicalModel> {
    let json: String = crate::sql_scalar!(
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
    pool: &DbPool,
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
    // Approving is a decision about someone else's model, so it needs its own authority rather
    // than the write permission every member already holds.
    if next == "approved" {
        let _ = get_model_for(pool, ctx, model_id, Permission::ModelApprove).await?;
    }
    if next == "published" {
        let canonical = super::canonical_for_model(pool, ctx, model_id).await?;
        let issues = crate::engines::validate(&canonical);
        let mut codes: Vec<String> = issues
            .iter()
            .filter(|issue| issue.level == "error")
            .map(|issue| issue.code.clone())
            .collect();
        codes.sort();
        codes.dedup();
        if !codes.is_empty() {
            return Err(AppError::Validation(format!(
                "cannot publish while validation errors remain: {}",
                codes.join(", ")
            )));
        }
        // Referential integrity is not the only thing a release has to satisfy: open high
        // risks and findings block publishing too, through the same decision the release-gate
        // endpoint answers with, judged by this model's own policy.
        let decision = super::release_gate(pool, ctx, model_id, None).await?;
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
    }
    let ts = now();
    if next == "approved" {
        crate::sql!(
            "UPDATE threat_models SET status=?, approved_by=?, approved_at=?, updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(next)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&ts)
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    } else {
        crate::sql!(
            "UPDATE threat_models SET status=?, updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(next)
        .bind(&ts)
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "transition",
        None,
        json!({
            "from": current.status,
            "to": next,
            "approver": if next == "approved" { Some(ctx.user_id.clone()) } else { None }
        }),
    )
    .await?;
    get_model(pool, ctx, model_id).await
}

pub async fn list_remediation(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<RemediationTask>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(crate::sql_as!(
        RemediationTask,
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
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    req: CreateRemediation,
) -> AppResult<RemediationTask> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let finding: Finding = sqlx::query_as(
        crate::db::translate(
            "SELECT * FROM findings WHERE id=? AND model_id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(&req.finding_id)
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let id = new_id();
    let ts = now();
    crate::sql!(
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
    crate::sql_as!(
        RemediationTask,
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn patch_remediation(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    req: PatchRemediation,
) -> AppResult<RemediationTask> {
    let current: RemediationTask = sqlx::query_as(
        crate::db::translate("SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?")
            .as_ref(),
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;
    let model_id: String = crate::sql_scalar!(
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
    crate::sql!(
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
    crate::sql_as!(
        RemediationTask,
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Remove a remediation task. Tasks are leaves, so nothing else depends on them.
pub async fn delete_remediation(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    let current: RemediationTask = sqlx::query_as(
        crate::db::translate("SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?")
            .as_ref(),
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;
    let model_id: String = crate::sql_scalar!(
        "SELECT f.model_id FROM findings f WHERE f.id=? AND f.organization_id=?",
    )
    .bind(&current.finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;
    let _ = get_model_for(pool, ctx, &model_id, Permission::ModelWrite).await?;

    let result = crate::sql!("DELETE FROM remediation_tasks WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("remediation task".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "remediation",
        Some(id),
        "delete",
        None,
        json!({"model_id": model_id, "finding_id": current.finding_id, "title": current.title}),
    )
    .await?;
    Ok(())
}

pub async fn list_control_catalog(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<Value>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    #[derive(sqlx::FromRow)]
    struct CatalogRow {
        control_id: String,
        name: String,
        description: Option<String>,
        objective: Option<String>,
        implementation_guidance: Option<String>,
        verification_procedure: Option<String>,
        evidence_requirements: Option<String>,
        taxonomy_json: String,
    }
    let rows: Vec<CatalogRow> = sqlx::query_as(crate::db::translate(
        "SELECT control_id, name, description, objective, implementation_guidance, verification_procedure, evidence_requirements, taxonomy_json
         FROM controls
         WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    ).as_ref())
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let taxonomy: Value =
                serde_json::from_str(&row.taxonomy_json).unwrap_or_else(|_| json!([]));
            json!({
                "control_id": row.control_id,
                "name": row.name,
                "description": row.description,
                "objective": row.objective,
                "implementation_guidance": row.implementation_guidance,
                "verification_procedure": row.verification_procedure,
                "evidence_requirements": row.evidence_requirements,
                "taxonomy": taxonomy,
            })
        })
        .collect())
}

pub async fn list_taxonomy(
    pool: &DbPool,
    ctx: &TenantCtx,
    scheme: Option<&str>,
) -> AppResult<Vec<crate::domain::TaxonomyItem>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    if let Some(scheme) = scheme.filter(|s| !s.trim().is_empty()) {
        return Ok(crate::sql_as!(
            crate::domain::TaxonomyItem,
            "SELECT * FROM taxonomy_items
             WHERE scheme=? AND (organization_id IS NULL OR organization_id=?)
             ORDER BY scheme, key",
        )
        .bind(scheme.trim())
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?);
    }
    Ok(crate::sql_as!(
        crate::domain::TaxonomyItem,
        "SELECT * FROM taxonomy_items
         WHERE organization_id IS NULL OR organization_id=?
         ORDER BY scheme, key",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub async fn seed_embedded_attack_catalog(pool: &DbPool) -> AppResult<()> {
    let row: Option<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT source, source_sha256 FROM attack_catalog WHERE id='attack-catalog'",
        )
        .as_ref(),
    )
    .fetch_optional(pool)
    .await?;
    let json = embedded_slim_json();
    if let Some((source, sha)) = &row {
        if source == "upload" {
            return Ok(());
        }
        let digest = format!("{:x}", Sha256::digest(json.as_bytes()));
        if source == "embedded" && sha == &digest {
            return Ok(());
        }
    }
    let catalog = load_embedded_slim();
    replace_global_attack_taxonomy(pool, &catalog, "embedded", None, json.as_bytes()).await?;
    Ok(())
}

pub async fn replace_global_attack_taxonomy(
    pool: &DbPool,
    catalog: &SlimAttackCatalog,
    source: &str,
    imported_by: Option<&str>,
    slim_bytes: &[u8],
) -> AppResult<AttackCatalogMeta> {
    if !catalog
        .items
        .iter()
        .any(|item| item.kind == "technique" || item.kind == "subtechnique")
    {
        return Err(AppError::Validation(
            "no enterprise ATT&CK techniques".into(),
        ));
    }
    let tactic_count = catalog
        .items
        .iter()
        .filter(|item| item.kind == "tactic")
        .count() as i64;
    let technique_count = catalog.items.len() as i64 - tactic_count;
    let digest = format!("{:x}", Sha256::digest(slim_bytes));
    let ts = now();
    let mut tx = pool.begin().await?;
    crate::sql!("DELETE FROM taxonomy_items WHERE scheme='ATT&CK' AND organization_id IS NULL")
        .execute(&mut *tx)
        .await?;
    for item in &catalog.items {
        let id = format!(
            "tax-attack-{}",
            item.key.to_ascii_lowercase().replace('.', "-")
        );
        let tactics_json = serde_json::to_string(&item.tactics)?;
        crate::sql!(
            "INSERT INTO taxonomy_items (id, organization_id, scheme, key, name, description, item_kind, parent_key, short_name, tactics_json, revoked)
             VALUES (?, NULL, 'ATT&CK', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&item.key)
        .bind(&item.name)
        .bind(&item.description)
        .bind(&item.kind)
        .bind(&item.parent_key)
        .bind(&item.short_name)
        .bind(&tactics_json)
        .bind(item.revoked)
        .execute(&mut *tx)
        .await?;
    }
    crate::sql!("DELETE FROM attack_catalog")
        .execute(&mut *tx)
        .await?;
    crate::sql!(
        "INSERT INTO attack_catalog (id, spec_version, domain, source, tactic_count, technique_count, imported_at, imported_by, source_sha256)
         VALUES ('attack-catalog', ?, 'enterprise-attack', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&catalog.spec_version)
    .bind(source)
    .bind(tactic_count)
    .bind(technique_count)
    .bind(&ts)
    .bind(imported_by)
    .bind(&digest)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(AttackCatalogMeta {
        spec_version: catalog.spec_version.clone(),
        domain: "enterprise-attack".into(),
        source: source.into(),
        tactic_count,
        technique_count,
        imported_at: ts,
        imported_by: imported_by.map(str::to_string),
        source_sha256: digest,
    })
}

pub async fn get_attack_catalog(pool: &DbPool, ctx: &TenantCtx) -> AppResult<AttackCatalogMeta> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    crate::sql_as!(AttackCatalogMeta,
        "SELECT spec_version, domain, source, tactic_count, technique_count, imported_at, imported_by, source_sha256
         FROM attack_catalog WHERE id='attack-catalog'",
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("attack catalog".into()))
}

pub async fn put_attack_catalog(
    pool: &DbPool,
    ctx: &TenantCtx,
    stix_json: &str,
) -> AppResult<AttackCatalogMeta> {
    ctx.require(Permission::Admin)?;
    let catalog =
        crate::engines::attack::extract_enterprise_stix(stix_json).map_err(AppError::Validation)?;
    if !catalog.items.iter().any(|item| item.kind == "tactic") {
        return Err(AppError::Validation("no enterprise ATT&CK tactics".into()));
    }
    let slim = serde_json::to_string(&catalog)?;
    let meta = replace_global_attack_taxonomy(
        pool,
        &catalog,
        "upload",
        Some(&ctx.user_id),
        slim.as_bytes(),
    )
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "attack_catalog",
        Some("attack-catalog"),
        "attack_catalog_import",
        None,
        json!({
            "spec_version": meta.spec_version,
            "tactic_count": meta.tactic_count,
            "technique_count": meta.technique_count,
            "source_sha256": meta.source_sha256,
        }),
    )
    .await?;
    Ok(meta)
}

#[derive(sqlx::FromRow)]
struct AttackTaxonomyRow {
    key: String,
    name: String,
    description: Option<String>,
    item_kind: Option<String>,
    parent_key: Option<String>,
    short_name: Option<String>,
    tactics_json: Option<String>,
    revoked: crate::db_bool::DbBool,
}

async fn load_attack_catalog_from_db(
    pool: &DbPool,
) -> AppResult<(AttackCatalogMeta, SlimAttackCatalog)> {
    let meta = crate::sql_as!(AttackCatalogMeta,
        "SELECT spec_version, domain, source, tactic_count, technique_count, imported_at, imported_by, source_sha256
         FROM attack_catalog WHERE id='attack-catalog'",
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("attack catalog".into()))?;
    let rows =
        crate::sql_as!(AttackTaxonomyRow,
        "SELECT key, name, description, item_kind, parent_key, short_name, tactics_json, revoked
         FROM taxonomy_items WHERE scheme='ATT&CK' AND organization_id IS NULL
         ORDER BY key",
    )
        .fetch_all(pool)
        .await?;
    let items = rows
        .into_iter()
        .map(|row| crate::engines::attack::SlimAttackItem {
            kind: row.item_kind.unwrap_or_else(|| "technique".into()),
            key: row.key,
            name: row.name,
            description: row.description,
            short_name: row.short_name,
            parent_key: row.parent_key,
            tactics: serde_json::from_str(row.tactics_json.as_deref().unwrap_or("[]"))
                .unwrap_or_default(),
            revoked: row.revoked.as_bool(),
        })
        .collect();
    Ok((
        meta.clone(),
        SlimAttackCatalog {
            spec_version: meta.spec_version,
            domain: meta.domain,
            items,
        },
    ))
}

fn mappings_from_json(raw: &str) -> Vec<crate::domain::TaxonomyMapping> {
    serde_json::from_str(raw).unwrap_or_default()
}

pub async fn attack_coverage(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<crate::domain::AttackCoverage> {
    let model = get_model(pool, ctx, model_id).await?;
    let (meta, catalog) = load_attack_catalog_from_db(pool).await?;
    let now = crate::ids::now();
    let today = now[..10].to_string();
    let candidates: Vec<(String, String)> = sqlx::query_as(
        crate::db::translate(&format!(
            "SELECT id, taxonomy_json FROM threat_candidates
         WHERE model_id=? AND organization_id=? AND {}",
            super::pending_candidate_sql("")
        ))
        .as_ref(),
    )
    .bind(&model.id)
    .bind(&ctx.organization_id)
    .bind(&today)
    .bind(&now)
    .fetch_all(pool)
    .await?;
    let threats: Vec<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id, taxonomy_json FROM threats WHERE model_id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(&model.id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let candidate_maps: Vec<(String, Vec<crate::domain::TaxonomyMapping>)> = candidates
        .into_iter()
        .map(|(id, raw)| (id, mappings_from_json(&raw)))
        .collect();
    let threat_maps: Vec<(String, Vec<crate::domain::TaxonomyMapping>)> = threats
        .into_iter()
        .map(|(id, raw)| (id, mappings_from_json(&raw)))
        .collect();
    let tactics = crate::engines::attack::rollup_coverage(&catalog, &candidate_maps, &threat_maps);
    Ok(crate::domain::AttackCoverage {
        spec_version: meta.spec_version,
        domain: meta.domain,
        tactics,
    })
}

pub async fn attack_navigator(pool: &DbPool, ctx: &TenantCtx, model_id: &str) -> AppResult<Value> {
    let coverage = attack_coverage(pool, ctx, model_id).await?;
    Ok(crate::engines::attack::navigator_layer(&coverage))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateTaxonomyItem {
    pub key: String,
    pub name: String,
    pub description: Option<String>,
}

/// Organization-scoped Custom taxonomy entries (global schemes are seeded read-only).
pub async fn create_taxonomy_item(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateTaxonomyItem,
) -> AppResult<crate::domain::TaxonomyItem> {
    ctx.require(Permission::Admin)?;
    let key = req.key.trim().to_string();
    let name = req.name.trim().to_string();
    if key.is_empty() || name.is_empty() {
        return Err(AppError::Validation(
            "Custom taxonomy requires key and name".into(),
        ));
    }
    if key.contains('/') || key.contains(':') {
        return Err(AppError::Validation(
            "Custom taxonomy key must not contain '/' or ':'".into(),
        ));
    }
    let id = format!(
        "tax-custom-{}-{}",
        &ctx.organization_id[..8.min(ctx.organization_id.len())],
        key.to_ascii_lowercase().replace([' ', '_'], "-")
    );
    let result = crate::sql!(
        "INSERT INTO taxonomy_items (id, organization_id, scheme, key, name, description)
         VALUES (?, ?, 'Custom', ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&key)
    .bind(&name)
    .bind(&req.description)
    .execute(pool)
    .await;
    if let Err(sqlx::Error::Database(db)) = &result {
        if db.message().contains("UNIQUE") {
            return Err(AppError::Validation(format!(
                "taxonomy key Custom/{key} already exists"
            )));
        }
    }
    result?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "taxonomy",
        Some(&id),
        "create",
        None,
        json!({"scheme": "Custom", "key": key, "name": name}),
    )
    .await?;
    crate::sql_as!(
        crate::domain::TaxonomyItem,
        "SELECT * FROM taxonomy_items WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn list_control_packs(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<crate::domain::ControlPack>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    Ok(crate::sql_as!(
        crate::domain::ControlPack,
        "SELECT id, organization_id, pack_id, version, name, status, immutable, created_at
         FROM control_packs
         WHERE organization_id IS NULL OR organization_id=?
         ORDER BY name, version",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateLibraryItem {
    pub library_id: String,
    pub name: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub stride: Option<String>,
    pub taxonomy: Option<Vec<crate::domain::TaxonomyMapping>>,
    /// When set, item is project-scoped; otherwise organization-scoped.
    pub project_id: Option<String>,
}

pub async fn create_library_item(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateLibraryItem,
) -> AppResult<Value> {
    let library_id = req.library_id.trim().to_string();
    let name = req.name.trim().to_string();
    if library_id.is_empty() || name.is_empty() {
        return Err(AppError::Validation(
            "library_id and name are required".into(),
        ));
    }
    if let Some(project_id) = req.project_id.as_deref() {
        on_project(pool, ctx, project_id, Permission::ModelWrite).await?;
    } else {
        ctx.require(Permission::Admin)?;
    }
    let mappings = req.taxonomy.unwrap_or_default();
    super::validate_taxonomy_mappings(pool, &ctx.organization_id, &mappings).await?;
    let taxonomy_json = serde_json::to_string(&mappings)?;
    let id = new_id();
    crate::sql!(
        "INSERT INTO threat_library_items (id, organization_id, project_id, library_id, name, description, severity, stride, taxonomy_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&req.project_id)
    .bind(&library_id)
    .bind(&name)
    .bind(&req.description)
    .bind(&req.severity)
    .bind(&req.stride)
    .bind(&taxonomy_json)
    .execute(pool)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.message().contains("UNIQUE") {
                return AppError::Validation(format!(
                    "library item {library_id} already exists in this scope"
                ));
            }
        }
        AppError::from(e)
    })?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "library",
        Some(&id),
        "create",
        None,
        json!({
            "library_id": library_id,
            "project_id": req.project_id,
            "name": name
        }),
    )
    .await?;
    Ok(json!({
        "id": id,
        "library_id": library_id,
        "name": name,
        "description": req.description,
        "severity": req.severity,
        "stride": req.stride,
        "taxonomy": mappings,
        "project_id": req.project_id,
        "organization_id": ctx.organization_id,
        "scope": if req.project_id.is_some() {
            "project"
        } else {
            "organization"
        },
    }))
}

pub async fn list_libraries(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: Option<&str>,
) -> AppResult<Vec<Value>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    if let Some(project_id) = project_id {
        on_project(pool, ctx, project_id, Permission::ProjectRead).await?;
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        Option<String>,
        Option<String>,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    )> = if let Some(project_id) = project_id {
        sqlx::query_as(crate::db::translate(
            "SELECT id, organization_id, project_id, library_id, name, severity, stride, taxonomy_json
             FROM threat_library_items
             WHERE organization_id IS NULL
                OR (organization_id=? AND project_id IS NULL)
                OR (organization_id=? AND project_id=?)
             ORDER BY CASE
                WHEN organization_id IS NULL THEN 0
                WHEN project_id IS NULL THEN 1
                ELSE 2
             END, name",
        ).as_ref())
        .bind(&ctx.organization_id)
        .bind(&ctx.organization_id)
        .bind(project_id)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as(crate::db::translate(
            "SELECT id, organization_id, project_id, library_id, name, severity, stride, taxonomy_json
             FROM threat_library_items
             WHERE organization_id IS NULL OR organization_id=?
             ORDER BY CASE WHEN organization_id IS NULL THEN 0 ELSE 1 END, name",
        ).as_ref())
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?
    };
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                organization_id,
                project_id,
                library_id,
                name,
                severity,
                stride,
                taxonomy_json,
            )| {
                let taxonomy: Value =
                    serde_json::from_str(&taxonomy_json).unwrap_or_else(|_| json!([]));
                let scope = if organization_id.is_none() {
                    "global"
                } else if project_id.is_some() {
                    "project"
                } else {
                    "organization"
                };
                json!({
                    "id": id,
                    "library_id": library_id,
                    "name": name,
                    "severity": severity,
                    "stride": stride,
                    "taxonomy": taxonomy,
                    "scope": scope,
                    "organization_id": organization_id,
                    "project_id": project_id,
                })
            },
        )
        .collect())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRuleVersion {
    pub pack_id: String,
    pub rule_id: String,
    pub version: String,
    pub name: String,
    pub yaml_text: String,
}

pub async fn create_rule_version(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateRuleVersion,
) -> AppResult<crate::domain::RuleVersion> {
    ctx.require(Permission::Admin)?;
    let pack_id = req.pack_id.trim().to_string();
    let rule_id = req.rule_id.trim().to_string();
    let version = req.version.trim().to_string();
    let name = req.name.trim().to_string();
    if pack_id.is_empty() || rule_id.is_empty() || version.is_empty() || name.is_empty() {
        return Err(AppError::Validation(
            "pack_id, rule_id, version and name are required".into(),
        ));
    }
    if req.yaml_text.trim().is_empty() {
        return Err(AppError::Validation("yaml_text is required".into()));
    }
    // Validate YAML parses as a rule definition.
    let _ = crate::engines::rule::parse_rule(&req.yaml_text)?;
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO rule_versions (id, organization_id, pack_id, rule_id, version, name, status, yaml_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&pack_id)
    .bind(&rule_id)
    .bind(&version)
    .bind(&name)
    .bind(&req.yaml_text)
    .bind(&ts)
    .execute(pool)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.message().contains("UNIQUE") {
                return AppError::Validation(format!(
                    "rule {pack_id}/{rule_id}@{version} already exists"
                ));
            }
        }
        AppError::from(e)
    })?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "rule_version",
        Some(&id),
        "create",
        None,
        json!({"pack_id": pack_id, "rule_id": rule_id, "version": version, "status": "draft"}),
    )
    .await?;
    crate::sql_as!(
        crate::domain::RuleVersion,
        "SELECT * FROM rule_versions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SimulateRule {
    pub model_id: String,
    pub yaml_text: Option<String>,
    pub rule_version_id: Option<String>,
}

pub async fn simulate_rule(pool: &DbPool, ctx: &TenantCtx, req: SimulateRule) -> AppResult<Value> {
    let model_id = req.model_id.trim();
    if model_id.is_empty() {
        return Err(AppError::Validation("model_id is required".into()));
    }
    let _ = super::get_model_for(pool, ctx, model_id, Permission::AnalysisRun).await?;

    let yaml = if let Some(version_id) = req.rule_version_id.as_deref() {
        let trimmed = version_id.trim();
        if trimmed.is_empty() {
            return Err(AppError::Validation("rule_version_id is empty".into()));
        }
        crate::sql_scalar!(
            String,
            "SELECT yaml_text FROM rule_versions WHERE id=? AND organization_id=?",
        )
        .bind(trimmed)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("rule_version".into()))?
    } else {
        let text = req.yaml_text.unwrap_or_default();
        if text.trim().is_empty() {
            return Err(AppError::Validation(
                "yaml_text or rule_version_id is required".into(),
            ));
        }
        text
    };

    let def = crate::engines::rule::parse_rule(&yaml)
        .map_err(|e| AppError::Validation(format!("invalid rule yaml: {e}")))?;
    let canonical = super::canonical_for_model(pool, ctx, model_id).await?;
    let issues = crate::engines::validate(&canonical);
    if crate::engines::validation::has_errors(&issues) {
        return Err(AppError::Validation("model has validation errors".into()));
    }
    let hits =
        crate::engines::analyze_with_rules(&canonical, &[def]).map_err(AppError::Internal)?;
    let hit_rows: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "rule_id": h.rule_id,
                "title": h.title,
                "severity": h.severity,
                "affected_element_ids": h.affected_element_ids,
                "evidence": h.evidence,
                "confidence": h.confidence,
            })
        })
        .collect();
    Ok(json!({
        "model_id": model_id,
        "hit_count": hit_rows.len(),
        "hits": hit_rows,
        "read_only": true,
        "note": "Simulation does not write threat candidates.",
    }))
}

pub async fn publish_rule_version(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<crate::domain::RuleVersion> {
    ctx.require(Permission::RulePublish)?;
    let current = crate::sql_as!(
        crate::domain::RuleVersion,
        "SELECT * FROM rule_versions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("rule_version".into()))?;
    if current.status == "published" {
        return Ok(current);
    }
    if current.status != "draft" {
        return Err(AppError::Validation(format!(
            "cannot publish rule version in status {}",
            current.status
        )));
    }
    crate::sql!("UPDATE rule_versions SET status='published' WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "rule_version",
        Some(id),
        "publish",
        None,
        json!({
            "pack_id": current.pack_id,
            "rule_id": current.rule_id,
            "version": current.version
        }),
    )
    .await?;
    crate::sql_as!(
        crate::domain::RuleVersion,
        "SELECT * FROM rule_versions WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn list_rule_versions(
    pool: &DbPool,
    ctx: &TenantCtx,
    pack_id: Option<&str>,
) -> AppResult<Vec<crate::domain::RuleVersion>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    if let Some(pack_id) = pack_id.filter(|s| !s.trim().is_empty()) {
        return Ok(crate::sql_as!(
            crate::domain::RuleVersion,
            "SELECT * FROM rule_versions
             WHERE pack_id=? AND (organization_id IS NULL OR organization_id=?)
             ORDER BY rule_id, version",
        )
        .bind(pack_id.trim())
        .bind(&ctx.organization_id)
        .fetch_all(pool)
        .await?);
    }
    Ok(crate::sql_as!(
        crate::domain::RuleVersion,
        "SELECT * FROM rule_versions
         WHERE organization_id IS NULL OR organization_id=?
         ORDER BY pack_id, rule_id, version",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RenameOrganization {
    pub name: String,
}

pub async fn rename_organization(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: RenameOrganization,
) -> AppResult<crate::domain::Organization> {
    ctx.require(Permission::Admin)?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::Validation("organization name is required".into()));
    }
    let ts = now();
    crate::sql!("UPDATE organizations SET name=?, updated_at=? WHERE id=?")
        .bind(&name)
        .bind(&ts)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "organization",
        Some(&ctx.organization_id),
        "rename",
        None,
        json!({"name": name}),
    )
    .await?;
    crate::sql_as!(
        crate::domain::Organization,
        "SELECT * FROM organizations WHERE id=?"
    )
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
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

pub async fn search(pool: &DbPool, ctx: &TenantCtx, query: &str) -> AppResult<SearchResponse> {
    let q = query.trim();
    if q.len() < 2 {
        return Err(AppError::Validation(
            "search query must be at least 2 characters".into(),
        ));
    }
    let pattern = format!("%{}%", q.to_ascii_lowercase());
    let mut hits = Vec::new();
    let scope_projects = !ctx.has(Permission::ProjectRead);
    let scope_models = !ctx.has(Permission::ModelRead);

    let mut project_sql = String::from(
        "SELECT id, name FROM projects WHERE organization_id=? AND lower(name) LIKE ?",
    );
    if scope_projects {
        project_sql.push_str(" AND ");
        project_sql.push_str(&project_visibility_sql("id"));
    }
    project_sql.push_str(" ORDER BY name LIMIT 8");
    let project_sql = crate::db::translate(&project_sql).into_owned();
    let mut project_query = sqlx::query_as::<_, (String, String)>(&project_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern);
    if scope_projects {
        project_query = project_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let projects = project_query.fetch_all(pool).await?;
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

    let mut model_sql = String::from(
        "SELECT m.id, m.name, m.project_id, p.name FROM threat_models m
         JOIN projects p ON p.id = m.project_id
         WHERE m.organization_id=? AND (lower(m.name) LIKE ? OR lower(COALESCE(m.description,'')) LIKE ?)",
    );
    if scope_models {
        model_sql.push_str(" AND ");
        model_sql.push_str(&model_visibility_sql("m.id"));
    }
    model_sql.push_str(" ORDER BY m.name LIMIT 8");
    let model_sql = crate::db::translate(&model_sql).into_owned();
    let mut model_query = sqlx::query_as::<_, (String, String, String, String)>(&model_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        model_query = model_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let models = model_query.fetch_all(pool).await?;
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

    let mut threat_sql = String::from(
        "SELECT id, title, model_id, severity FROM threats
         WHERE organization_id=? AND (lower(title) LIKE ? OR lower(COALESCE(description,'')) LIKE ? OR lower(taxonomy_json) LIKE ?)",
    );
    if scope_models {
        threat_sql.push_str(" AND ");
        threat_sql.push_str(&model_visibility_sql("model_id"));
    }
    threat_sql.push_str(" ORDER BY updated_at DESC LIMIT 10");
    let threat_sql = crate::db::translate(&threat_sql).into_owned();
    let mut threat_query =
        sqlx::query_as::<_, (String, String, String, Option<String>)>(&threat_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern);
    if scope_models {
        threat_query = threat_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let threats = threat_query.fetch_all(pool).await?;
    for (id, title, model_id, severity) in threats {
        hits.push(SearchHit {
            kind: "threat".into(),
            id: id.clone(),
            title,
            subtitle: severity,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=threats&selected={id}"),
        });
    }

    let mut finding_sql = String::from(
        "SELECT id, title, model_id, status FROM findings
         WHERE organization_id=? AND lower(title) LIKE ?",
    );
    if scope_models {
        finding_sql.push_str(" AND ");
        finding_sql.push_str(&model_visibility_sql("model_id"));
    }
    finding_sql.push_str(" ORDER BY updated_at DESC LIMIT 8");
    let finding_sql = crate::db::translate(&finding_sql).into_owned();
    let mut finding_query = sqlx::query_as::<_, (String, String, String, String)>(&finding_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern);
    if scope_models {
        finding_query = finding_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let findings = finding_query.fetch_all(pool).await?;
    for (id, title, model_id, status) in findings {
        hits.push(SearchHit {
            kind: "finding".into(),
            id: id.clone(),
            title,
            subtitle: Some(status),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=findings&selected={id}"),
        });
    }

    let mut candidate_sql = format!(
        "SELECT id, title, model_id, rule_id FROM threat_candidates
         WHERE organization_id=? AND {}
           AND (lower(title) LIKE ? OR lower(rule_id) LIKE ?)",
        super::pending_candidate_sql("")
    );
    if scope_models {
        candidate_sql.push_str(" AND ");
        candidate_sql.push_str(&model_visibility_sql("model_id"));
    }
    candidate_sql.push_str(" ORDER BY updated_at DESC LIMIT 8");
    let candidate_sql = crate::db::translate(&candidate_sql).into_owned();
    let search_now = crate::ids::now();
    let search_today = search_now[..10].to_string();
    let mut candidate_query = sqlx::query_as::<_, (String, String, String, String)>(&candidate_sql)
        .bind(&ctx.organization_id)
        .bind(&search_today)
        .bind(&search_now)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        candidate_query = candidate_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let candidates = candidate_query.fetch_all(pool).await?;
    for (id, title, model_id, rule_id) in candidates {
        hits.push(SearchHit {
            kind: "candidate".into(),
            id: id.clone(),
            title,
            subtitle: Some(rule_id),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=candidates&selected={id}"),
        });
    }

    let mut risk_sql = String::from(
        "SELECT r.id, r.title, r.model_id, r.status,
                (SELECT NULLIF(TRIM(t.accept_expires_at), '') FROM risk_treatments t
                  WHERE t.organization_id = r.organization_id AND t.risk_id = r.id
                  ORDER BY t.created_at DESC, t.id DESC LIMIT 1) AS accept_expires_at
         FROM risks r
         WHERE r.organization_id=? AND lower(r.title) LIKE ?",
    );
    if scope_models {
        risk_sql.push_str(" AND ");
        risk_sql.push_str(&model_visibility_sql("model_id"));
    }
    risk_sql.push_str(" ORDER BY updated_at DESC LIMIT 8");
    let risk_sql = crate::db::translate(&risk_sql).into_owned();
    let mut risk_query =
        sqlx::query_as::<_, (String, String, String, String, Option<String>)>(&risk_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern);
    if scope_models {
        risk_query = risk_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let risks = risk_query.fetch_all(pool).await?;
    let risk_today = now()[..10].to_string();
    for (id, title, model_id, status, accept_expires_at) in risks {
        // Say the same thing the technical report says: an accepted risk whose review date has
        // passed is open work again, so the hit must not read as a settled acceptance.
        let subtitle = match accept_expires_at
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            Some(expires) if status == "accepted" && expires < risk_today.as_str() => {
                format!("accepted (expired {expires})")
            }
            _ => status,
        };
        hits.push(SearchHit {
            kind: "risk".into(),
            id: id.clone(),
            title,
            subtitle: Some(subtitle),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=risks&selected={id}"),
        });
    }

    let mut control_sql = String::from(
        "SELECT id, control_id, model_id, status FROM control_implementations
         WHERE organization_id=? AND (lower(control_id) LIKE ? OR lower(COALESCE(notes,'')) LIKE ?)",
    );
    if scope_models {
        control_sql.push_str(" AND ");
        control_sql.push_str(&model_visibility_sql("model_id"));
    }
    control_sql.push_str(" ORDER BY updated_at DESC LIMIT 8");
    let control_sql = crate::db::translate(&control_sql).into_owned();
    let mut control_query = sqlx::query_as::<_, (String, String, String, String)>(&control_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        control_query = control_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let controls = control_query.fetch_all(pool).await?;
    for (id, control_id, model_id, status) in controls {
        hits.push(SearchHit {
            kind: "control".into(),
            id: id.clone(),
            title: control_id,
            subtitle: Some(status),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=controls&selected={id}"),
        });
    }

    let mut scenario_sql = String::from(
        "SELECT s.id, s.title, t.model_id, s.actor FROM threat_scenarios s
         JOIN threats t ON t.id = s.threat_id
         WHERE s.organization_id=? AND (lower(s.title) LIKE ? OR lower(COALESCE(s.description,'')) LIKE ?)",
    );
    if scope_models {
        scenario_sql.push_str(" AND ");
        scenario_sql.push_str(&model_visibility_sql("t.model_id"));
    }
    scenario_sql.push_str(" ORDER BY s.created_at DESC LIMIT 8");
    let scenario_sql = crate::db::translate(&scenario_sql).into_owned();
    let mut scenario_query =
        sqlx::query_as::<_, (String, String, String, Option<String>)>(&scenario_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern)
            .bind(&pattern);
    if scope_models {
        scenario_query = scenario_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let scenarios = scenario_query.fetch_all(pool).await?;
    for (id, title, model_id, actor) in scenarios {
        hits.push(SearchHit {
            kind: "scenario".into(),
            id: id.clone(),
            title,
            subtitle: actor,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=scenarios&selected={id}"),
        });
    }

    let mut remediation_sql = String::from(
        "SELECT r.id, r.title, f.model_id, r.status FROM remediation_tasks r
         JOIN findings f ON f.id = r.finding_id
         WHERE r.organization_id=? AND lower(r.title) LIKE ?",
    );
    if scope_models {
        remediation_sql.push_str(" AND ");
        remediation_sql.push_str(&model_visibility_sql("f.model_id"));
    }
    remediation_sql.push_str(" ORDER BY r.updated_at DESC LIMIT 8");
    let remediation_sql = crate::db::translate(&remediation_sql).into_owned();
    let mut remediation_query =
        sqlx::query_as::<_, (String, String, String, String)>(&remediation_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern);
    if scope_models {
        remediation_query = remediation_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let tasks = remediation_query.fetch_all(pool).await?;
    for (id, title, model_id, status) in tasks {
        hits.push(SearchHit {
            kind: "remediation".into(),
            id: id.clone(),
            title,
            subtitle: Some(status),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=remediation&selected={id}"),
        });
    }

    let mut asset_sql = String::from(
        "SELECT id, name, model_id, classification FROM assets
         WHERE organization_id=? AND (lower(name) LIKE ? OR lower(COALESCE(description,'')) LIKE ?)",
    );
    if scope_models {
        asset_sql.push_str(" AND ");
        asset_sql.push_str(&model_visibility_sql("model_id"));
    }
    asset_sql.push_str(" ORDER BY created_at DESC LIMIT 8");
    let asset_sql = crate::db::translate(&asset_sql).into_owned();
    let mut asset_query = sqlx::query_as::<_, (String, String, String, Option<String>)>(&asset_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        asset_query = asset_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let assets = asset_query.fetch_all(pool).await?;
    for (id, name, model_id, classification) in assets {
        hits.push(SearchHit {
            kind: "asset".into(),
            id: id.clone(),
            title: name,
            subtitle: classification,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=assets&selected={id}"),
        });
    }

    let mut data_sql = String::from(
        "SELECT id, name, model_id, sensitivity FROM data_objects
         WHERE organization_id=? AND (lower(name) LIKE ? OR lower(COALESCE(classification,'')) LIKE ?)",
    );
    if scope_models {
        data_sql.push_str(" AND ");
        data_sql.push_str(&model_visibility_sql("model_id"));
    }
    data_sql.push_str(" ORDER BY created_at DESC LIMIT 8");
    let data_sql = crate::db::translate(&data_sql).into_owned();
    let mut data_query = sqlx::query_as::<_, (String, String, String, Option<String>)>(&data_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        data_query = data_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let data_objects = data_query.fetch_all(pool).await?;
    for (id, name, model_id, sensitivity) in data_objects {
        hits.push(SearchHit {
            kind: "data".into(),
            id: id.clone(),
            title: name,
            subtitle: sensitivity,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=assets&selected={id}"),
        });
    }

    let mut evidence_sql = String::from(
        "SELECT id, title, model_id, kind FROM evidence
         WHERE organization_id=?
           AND (lower(title) LIKE ?
                OR lower(COALESCE(body,'')) LIKE ?
                OR lower(COALESCE(url,'')) LIKE ?)",
    );
    if scope_models {
        evidence_sql.push_str(" AND ");
        evidence_sql.push_str(&model_visibility_sql("model_id"));
    }
    evidence_sql.push_str(" ORDER BY created_at DESC LIMIT 8");
    let evidence_sql = crate::db::translate(&evidence_sql).into_owned();
    let mut evidence_query = sqlx::query_as::<_, (String, String, String, String)>(&evidence_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        evidence_query = evidence_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let evidence_rows = evidence_query.fetch_all(pool).await?;
    for (id, title, model_id, kind) in evidence_rows {
        hits.push(SearchHit {
            kind: "evidence".into(),
            id: id.clone(),
            title,
            subtitle: Some(kind),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=evidence&selected={id}"),
        });
    }

    let mut comment_sql = String::from(
        "SELECT id, body, model_id, related_type FROM model_comments
         WHERE organization_id=? AND lower(body) LIKE ?",
    );
    if scope_models {
        comment_sql.push_str(" AND ");
        comment_sql.push_str(&model_visibility_sql("model_id"));
    }
    comment_sql.push_str(" ORDER BY updated_at DESC LIMIT 8");
    let comment_sql = crate::db::translate(&comment_sql).into_owned();
    let mut comment_query =
        sqlx::query_as::<_, (String, String, String, Option<String>)>(&comment_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern);
    if scope_models {
        comment_query = comment_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let comments = comment_query.fetch_all(pool).await?;
    for (id, body, model_id, related_type) in comments {
        hits.push(SearchHit {
            kind: "comment".into(),
            id: id.clone(),
            title: body,
            subtitle: related_type,
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=activity&selected={id}"),
        });
    }

    let mut reference_sql = String::from(
        "SELECT id, COALESCE(title, url, ''), model_id, related_type FROM references_table
         WHERE organization_id=? AND model_id IS NOT NULL
           AND (lower(COALESCE(title,'')) LIKE ? OR lower(COALESCE(url,'')) LIKE ?)",
    );
    if scope_models {
        reference_sql.push_str(" AND ");
        reference_sql.push_str(&model_visibility_sql("model_id"));
    }
    reference_sql.push_str(" ORDER BY created_at DESC LIMIT 8");
    let reference_sql = crate::db::translate(&reference_sql).into_owned();
    let mut reference_query = sqlx::query_as::<_, (String, String, String, String)>(&reference_sql)
        .bind(&ctx.organization_id)
        .bind(&pattern)
        .bind(&pattern);
    if scope_models {
        reference_query = reference_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let references = reference_query.fetch_all(pool).await?;
    for (id, title, model_id, related_type) in references {
        hits.push(SearchHit {
            kind: "reference".into(),
            id: id.clone(),
            title,
            subtitle: Some(related_type),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=evidence&selected={id}"),
        });
    }

    let mut exception_sql = String::from(
        "SELECT id, rule_id, model_id, reason, expires_at FROM rule_exceptions
         WHERE organization_id=? AND (lower(rule_id) LIKE ? OR lower(reason) LIKE ?)",
    );
    if scope_models {
        exception_sql.push_str(" AND ");
        exception_sql.push_str(&model_visibility_sql("model_id"));
    }
    exception_sql.push_str(" ORDER BY created_at DESC LIMIT 8");
    let exception_sql = crate::db::translate(&exception_sql).into_owned();
    let mut exception_query =
        sqlx::query_as::<_, (String, String, String, String, Option<String>)>(&exception_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern)
            .bind(&pattern);
    if scope_models {
        exception_query = exception_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let exceptions = exception_query.fetch_all(pool).await?;
    let exception_now = now();
    for (id, rule_id, model_id, reason, expires_at) in exceptions {
        // Say the same thing the Review tab says: an expired exception is still findable, but
        // it is marked as no longer skipping the rule.
        let subtitle = match expires_at
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            None => reason,
            Some(expires) if super::exception_is_active(Some(expires), &exception_now) => {
                format!("{reason} — expires {expires}")
            }
            Some(expires) => {
                format!("{reason} — expired {expires} (no longer skips the rule)")
            }
        };
        hits.push(SearchHit {
            kind: "exception".into(),
            id: id.clone(),
            title: rule_id,
            subtitle: Some(subtitle),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=candidates&selected={id}"),
        });
    }

    let library: Vec<(String, String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT library_id, name, severity FROM threat_library_items
         WHERE (organization_id IS NULL OR organization_id=?)
           AND (lower(name) LIKE ? OR lower(taxonomy_json) LIKE ?)
         ORDER BY name LIMIT 8",
        )
        .as_ref(),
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

    let mut requirement_sql = String::from(
        "SELECT id, code, title, model_id, status FROM security_requirements
         WHERE organization_id=? AND (lower(code) LIKE ? OR lower(title) LIKE ? OR lower(statement) LIKE ?)",
    );
    if scope_models {
        requirement_sql.push_str(" AND ");
        requirement_sql.push_str(&model_visibility_sql("model_id"));
    }
    requirement_sql.push_str(" ORDER BY code LIMIT 8");
    let requirement_sql = crate::db::translate(&requirement_sql).into_owned();
    let mut requirement_query =
        sqlx::query_as::<_, (String, String, String, String, String)>(&requirement_sql)
            .bind(&ctx.organization_id)
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern);
    if scope_models {
        requirement_query = requirement_query
            .bind(&ctx.organization_id)
            .bind(&ctx.user_id)
            .bind(&ctx.user_id);
    }
    let requirements = requirement_query.fetch_all(pool).await?;
    for (id, code, title, model_id, status) in requirements {
        hits.push(SearchHit {
            kind: "requirement".into(),
            id: id.clone(),
            title: format!("{code} {title}"),
            subtitle: Some(status),
            model_id: Some(model_id.clone()),
            project_id: None,
            href: format!("/models/{model_id}?tab=requirements&selected={id}"),
        });
    }

    Ok(SearchResponse {
        query: q.to_string(),
        hits,
    })
}

pub async fn list_templates(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<ModelTemplate>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    Ok(crate::sql_as!(ModelTemplate,
        "SELECT * FROM model_templates WHERE organization_id IS NULL OR organization_id=? ORDER BY name",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

fn validate_report_kind_format(kind: &str, format: &str) -> AppResult<(String, String)> {
    let kind = kind.trim().to_ascii_lowercase();
    let format = format.trim().to_ascii_lowercase();
    match kind.as_str() {
        "technical" | "executive" => {}
        _ => {
            return Err(AppError::Validation(
                "report template kind must be technical or executive".into(),
            ))
        }
    }
    let parsed = crate::engines::report::ReportFormat::parse(Some(&format))?;
    Ok((kind, parsed.as_str().to_string()))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportTemplateView {
    pub kind: String,
    pub format: String,
    pub name: String,
    pub body: String,
    pub source: String,
    pub updated_at: Option<String>,
    pub updated_by: Option<String>,
}

pub async fn list_report_templates(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<ReportTemplateView>> {
    super::require_granted(pool, ctx, Permission::ReportGenerate).await?;
    let overrides: Vec<ReportTemplate> = sqlx::query_as(
        crate::db::translate(
            "SELECT * FROM report_templates WHERE organization_id=? ORDER BY kind, format",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for kind in ["technical", "executive"] {
        for format in [
            crate::engines::report::ReportFormat::Markdown,
            crate::engines::report::ReportFormat::Html,
        ] {
            let builtin = crate::engines::report::builtin_template(kind, format)?;
            if let Some(row) = overrides
                .iter()
                .find(|r| r.kind == kind && r.format == format.as_str())
            {
                out.push(ReportTemplateView {
                    kind: kind.into(),
                    format: format.as_str().into(),
                    name: row.name.clone(),
                    body: row.body.clone(),
                    source: "organization".into(),
                    updated_at: Some(row.updated_at.clone()),
                    updated_by: row.updated_by.clone(),
                });
            } else {
                out.push(ReportTemplateView {
                    kind: kind.into(),
                    format: format.as_str().into(),
                    name: format!("Built-in {kind} ({})", format.as_str()),
                    body: builtin.to_string(),
                    source: "builtin".into(),
                    updated_at: None,
                    updated_by: None,
                });
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertReportTemplate {
    pub name: Option<String>,
    pub body: String,
}

pub async fn upsert_report_template(
    pool: &DbPool,
    ctx: &TenantCtx,
    kind: &str,
    format: &str,
    req: UpsertReportTemplate,
) -> AppResult<ReportTemplate> {
    ctx.require(Permission::Admin)?;
    let (kind, format) = validate_report_kind_format(kind, format)?;
    let body = req.body;
    if body.trim().is_empty() {
        return Err(AppError::Validation(
            "report template body is required".into(),
        ));
    }
    // Reject templates that cannot compile with empty context keys present as strings.
    let mut env = minijinja::Environment::new();
    env.add_template("preview", &body)
        .map_err(|e| AppError::Validation(format!("invalid template: {e}")))?;
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Organization {kind} ({format})"));
    let ts = now();
    let existing: Option<String> = crate::sql_scalar!(
        "SELECT id FROM report_templates WHERE organization_id=? AND kind=? AND format=?",
    )
    .bind(&ctx.organization_id)
    .bind(&kind)
    .bind(&format)
    .fetch_optional(pool)
    .await?;
    let id = if let Some(id) = existing {
        crate::sql!(
            "UPDATE report_templates SET name=?, body=?, updated_by=?, updated_at=?
             WHERE id=? AND organization_id=?",
        )
        .bind(&name)
        .bind(&body)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
        id
    } else {
        let id = new_id();
        crate::sql!(
            "INSERT INTO report_templates (id, organization_id, kind, format, name, body, updated_by, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(&kind)
        .bind(&format)
        .bind(&name)
        .bind(&body)
        .bind(&ctx.user_id)
        .bind(&ts)
        .bind(&ts)
        .execute(pool)
        .await?;
        id
    };
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "report_template",
        Some(&id),
        "upsert",
        None,
        json!({"kind": kind, "format": format}),
    )
    .await?;
    crate::sql_as!(
        ReportTemplate,
        "SELECT * FROM report_templates WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn delete_report_template(
    pool: &DbPool,
    ctx: &TenantCtx,
    kind: &str,
    format: &str,
) -> AppResult<()> {
    ctx.require(Permission::Admin)?;
    let (kind, format) = validate_report_kind_format(kind, format)?;
    let result =
        crate::sql!("DELETE FROM report_templates WHERE organization_id=? AND kind=? AND format=?")
            .bind(&ctx.organization_id)
            .bind(&kind)
            .bind(&format)
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("report template".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "report_template",
        None,
        "delete",
        None,
        json!({"kind": kind, "format": format}),
    )
    .await?;
    Ok(())
}

pub async fn load_report_template_body(
    pool: &DbPool,
    organization_id: &str,
    kind: &str,
    format: crate::engines::report::ReportFormat,
) -> AppResult<Option<String>> {
    Ok(crate::sql_scalar!(
        "SELECT body FROM report_templates WHERE organization_id=? AND kind=? AND format=?",
    )
    .bind(organization_id)
    .bind(kind)
    .bind(format.as_str())
    .fetch_optional(pool)
    .await?)
}

const DEFAULT_AUDIT_ROUTINE_DAYS: i64 = 365;
const DEFAULT_REPORTS_DAYS: i64 = 365;
const DEFAULT_JOBS_DAYS: i64 = 90;
const DEFAULT_ANALYSIS_RUNS_DAYS: i64 = 365;

/// Audit actions that must never be purged by routine retention.
pub fn critical_audit_actions() -> &'static [&'static str] {
    &[
        "setup",
        "invite",
        "login",
        "logout_all",
        "password_change",
        "password_reset_request",
        "password_reset_confirm",
        "email_verify_request",
        "email_verify_confirm",
        "override",
        "treat",
        "verify",
        "status",
        "import",
        "import_commit",
        "attack_catalog_import",
        "lock",
        "unlock",
        "transition",
        "retention_update",
        "retention_purge",
    ]
}

/// Resource types whose audit trail is always retained (security-sensitive).
pub fn critical_audit_resource_types() -> &'static [&'static str] {
    &[
        "api_token",
        "organization_settings",
        "role",
        "project_member",
        "threat_model_member",
        "user",
    ]
}

async fn ensure_org_settings(
    pool: &DbPool,
    organization_id: &str,
) -> AppResult<OrganizationSettings> {
    if let Some(row) = crate::sql_as!(
        OrganizationSettings,
        "SELECT * FROM organization_settings WHERE organization_id=?",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?
    {
        return Ok(row);
    }
    let ts = now();
    crate::sql!(
        "INSERT INTO organization_settings
         (organization_id, audit_routine_days, reports_days, jobs_days, analysis_runs_days, updated_at)
         VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(organization_id)
    .bind(DEFAULT_AUDIT_ROUTINE_DAYS)
    .bind(DEFAULT_REPORTS_DAYS)
    .bind(DEFAULT_JOBS_DAYS)
    .bind(DEFAULT_ANALYSIS_RUNS_DAYS)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql_as!(
        OrganizationSettings,
        "SELECT * FROM organization_settings WHERE organization_id=?",
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn get_retention_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<OrganizationSettings> {
    ctx.require(Permission::Admin)?;
    ensure_org_settings(pool, &ctx.organization_id).await
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertRetentionPolicy {
    pub audit_routine_days: Option<i64>,
    pub reports_days: Option<i64>,
    pub jobs_days: Option<i64>,
    pub analysis_runs_days: Option<i64>,
}

fn validate_retention_days(label: &str, days: i64) -> AppResult<i64> {
    if !(1..=3650).contains(&days) {
        return Err(AppError::Validation(format!(
            "{label} must be between 1 and 3650 days"
        )));
    }
    Ok(days)
}

pub async fn update_retention_policy(
    pool: &DbPool,
    ctx: &TenantCtx,
    req: UpsertRetentionPolicy,
) -> AppResult<OrganizationSettings> {
    ctx.require(Permission::Admin)?;
    let current = ensure_org_settings(pool, &ctx.organization_id).await?;
    let audit_routine_days = match req.audit_routine_days {
        Some(v) => validate_retention_days("audit_routine_days", v)?,
        None => current.audit_routine_days,
    };
    let reports_days = match req.reports_days {
        Some(v) => validate_retention_days("reports_days", v)?,
        None => current.reports_days,
    };
    let jobs_days = match req.jobs_days {
        Some(v) => validate_retention_days("jobs_days", v)?,
        None => current.jobs_days,
    };
    let analysis_runs_days = match req.analysis_runs_days {
        Some(v) => validate_retention_days("analysis_runs_days", v)?,
        None => current.analysis_runs_days,
    };
    let ts = now();
    crate::sql!(
        "UPDATE organization_settings
         SET audit_routine_days=?, reports_days=?, jobs_days=?, analysis_runs_days=?, updated_by=?, updated_at=?
         WHERE organization_id=?",
    )
    .bind(audit_routine_days)
    .bind(reports_days)
    .bind(jobs_days)
    .bind(analysis_runs_days)
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ctx.organization_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "organization_settings",
        Some(&ctx.organization_id),
        "retention_update",
        None,
        json!({
            "audit_routine_days": audit_routine_days,
            "reports_days": reports_days,
            "jobs_days": jobs_days,
            "analysis_runs_days": analysis_runs_days,
        }),
    )
    .await?;
    ensure_org_settings(pool, &ctx.organization_id).await
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RetentionPurgeResult {
    pub deleted_audit_events: u64,
    pub deleted_reports: u64,
    pub deleted_jobs: u64,
    pub deleted_analysis_runs: u64,
}

fn cutoff_rfc3339(days: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days)).to_rfc3339()
}

pub async fn purge_retention(pool: &DbPool, ctx: &TenantCtx) -> AppResult<RetentionPurgeResult> {
    ctx.require(Permission::Admin)?;
    let settings = ensure_org_settings(pool, &ctx.organization_id).await?;
    let audit_cutoff = cutoff_rfc3339(settings.audit_routine_days);
    let reports_cutoff = cutoff_rfc3339(settings.reports_days);
    let jobs_cutoff = cutoff_rfc3339(settings.jobs_days);
    let analysis_cutoff = cutoff_rfc3339(settings.analysis_runs_days);

    let critical_actions = critical_audit_actions();
    let critical_types = critical_audit_resource_types();
    let action_ph = critical_actions
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let type_ph = critical_types
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "DELETE FROM audit_events
         WHERE organization_id=?
           AND created_at < ?
           AND action NOT IN ({action_ph})
           AND resource_type NOT IN ({type_ph})"
    );
    let sql = crate::db::translate(&sql).into_owned();
    let mut query = sqlx::query(&sql)
        .bind(&ctx.organization_id)
        .bind(&audit_cutoff);
    for action in critical_actions {
        query = query.bind(*action);
    }
    for resource_type in critical_types {
        query = query.bind(*resource_type);
    }
    let deleted_audit_events = query.execute(pool).await?.rows_affected();

    let deleted_reports =
        crate::sql!("DELETE FROM reports WHERE organization_id=? AND created_at < ?")
            .bind(&ctx.organization_id)
            .bind(&reports_cutoff)
            .execute(pool)
            .await?
            .rows_affected();

    let deleted_jobs = crate::sql!("DELETE FROM jobs WHERE organization_id=? AND created_at < ?")
        .bind(&ctx.organization_id)
        .bind(&jobs_cutoff)
        .execute(pool)
        .await?
        .rows_affected();

    // analysis_results cascade via FK if present; otherwise delete children first.
    let old_runs: Vec<String> = crate::sql_scalar!(
        "SELECT id FROM analysis_runs WHERE organization_id=? AND created_at < ?",
    )
    .bind(&ctx.organization_id)
    .bind(&analysis_cutoff)
    .fetch_all(pool)
    .await?;
    for run_id in &old_runs {
        crate::sql!("DELETE FROM analysis_results WHERE analysis_run_id=?")
            .bind(run_id)
            .execute(pool)
            .await?;
    }
    let deleted_analysis_runs =
        crate::sql!("DELETE FROM analysis_runs WHERE organization_id=? AND created_at < ?")
            .bind(&ctx.organization_id)
            .bind(&analysis_cutoff)
            .execute(pool)
            .await?
            .rows_affected();

    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "organization_settings",
        Some(&ctx.organization_id),
        "retention_purge",
        None,
        json!({
            "deleted_audit_events": deleted_audit_events,
            "deleted_reports": deleted_reports,
            "deleted_jobs": deleted_jobs,
            "deleted_analysis_runs": deleted_analysis_runs,
        }),
    )
    .await?;

    Ok(RetentionPurgeResult {
        deleted_audit_events,
        deleted_reports,
        deleted_jobs,
        deleted_analysis_runs,
    })
}

pub fn list_plugins(plugins_dir: &std::path::Path) -> Vec<crate::plugin::PluginManifest> {
    crate::plugin::installed(plugins_dir)
}

pub async fn ctx_from_api_token(pool: &DbPool, token: &str) -> AppResult<TenantCtx> {
    let token_hash = hash_token(token);
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        crate::db::translate(
            "SELECT user_id, organization_id, expires_at FROM api_tokens WHERE token_hash=?",
        )
        .as_ref(),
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
    crate::sql!("UPDATE api_tokens SET last_used_at=? WHERE token_hash=?")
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
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<crate::domain::Report>> {
    let _ = get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as(
        crate::db::translate(
            "SELECT * FROM reports WHERE model_id=? AND organization_id=? ORDER BY created_at DESC",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await?)
}

pub fn seed_template_yaml() -> &'static str {
    include_str!("../../examples/example-threat-model.yaml")
}

pub async fn ensure_builtin_template(pool: &DbPool) -> AppResult<()> {
    let ts = now();
    crate::sql!(
        "INSERT INTO model_templates (id, organization_id, name, description, profile, architecture_json, created_at)
         VALUES ('tmpl-rest-api', NULL, 'REST API', 'Example internet-facing API with a data store', 'web-api', ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(seed_template_yaml())
    .bind(ts)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn apply_template(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    template_id: &str,
) -> AppResult<crate::domain::Architecture> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelWrite).await?;
    let tmpl: ModelTemplate = sqlx::query_as(crate::db::translate(
        "SELECT * FROM model_templates WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
    ).as_ref())
    .bind(template_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("template".into()))?;
    let architecture = import_model(pool, ctx, model_id, &tmpl.architecture_json, false).await?;
    if let Some(profile) = &tmpl.profile {
        crate::sql!(
            "UPDATE threat_models SET profile=?, updated_at=? WHERE id=? AND organization_id=?",
        )
        .bind(profile)
        .bind(now())
        .bind(model_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    }
    Ok(architecture)
}

pub async fn default_risk_def(pool: &DbPool, organization_id: &str) -> AppResult<RiskModelDef> {
    let json: Option<String> = crate::sql_scalar!(
        "SELECT definition_json FROM risk_models
         WHERE is_default=TRUE AND (organization_id IS NULL OR organization_id=?)
         ORDER BY organization_id DESC LIMIT 1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(json.map(|j| RiskModelDef::parse(&j)).unwrap_or_default())
}

/// The definition of one model the organization can see, for a caller that names a model rather
/// than taking the default. A global model is visible to every organization; another tenant's is
/// not, and answers as not found rather than as a permission error, so an id cannot be probed.
pub async fn risk_model_def(
    pool: &DbPool,
    organization_id: &str,
    id: &str,
) -> AppResult<RiskModelDef> {
    let json: Option<String> = crate::sql_scalar!(
        "SELECT definition_json FROM risk_models
         WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
    )
    .bind(id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    json.map(|json| RiskModelDef::parse(&json))
        .ok_or_else(|| AppError::NotFound("risk_model".into()))
}

/// Label recorded on analysis runs, e.g. `Default DREAD@1.0.0`.
pub async fn default_risk_model_version(pool: &DbPool, organization_id: &str) -> AppResult<String> {
    let row: Option<(String, String)> = sqlx::query_as(
        crate::db::translate(
            "SELECT name, version FROM risk_models
         WHERE is_default=TRUE AND (organization_id IS NULL OR organization_id=?)
         ORDER BY organization_id DESC LIMIT 1",
        )
        .as_ref(),
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    Ok(row
        .map(|(name, version)| format!("{name}@{version}"))
        .unwrap_or_else(|| "Default DREAD@1.0.0".into()))
}

pub async fn list_roles(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<Role>> {
    ctx.require(Permission::ProjectRead)?;
    Ok(crate::sql_as!(
        Role,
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

pub async fn create_role(pool: &DbPool, ctx: &TenantCtx, req: CreateRole) -> AppResult<Role> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO roles (id, organization_id, name, description, is_system, created_at)
         VALUES (?, ?, ?, ?, FALSE, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.name.trim())
    .bind(&req.description)
    .bind(&ts)
    .execute(pool)
    .await?;
    for key in &req.permissions {
        crate::sql!(
            "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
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
    crate::sql_as!(Role, "SELECT * FROM roles WHERE id=? AND organization_id=?")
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

pub async fn list_risk_models(pool: &DbPool, ctx: &TenantCtx) -> AppResult<Vec<RiskModel>> {
    super::require_granted(pool, ctx, Permission::ModelRead).await?;
    Ok(crate::sql_as!(RiskModel,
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
    pool: &DbPool,
    ctx: &TenantCtx,
    req: CreateRiskModel,
) -> AppResult<RiskModel> {
    ctx.require(Permission::Admin)?;
    let id = new_id();
    let ts = now();
    let mut definition = serde_json::to_value(&req.definition)?;
    // The definition is normalized before it is stored: a damaged definition would otherwise sit in
    // the table and be silently replaced by the built-in default on every read, so what the row
    // says and what scores risks would disagree. Every part the method scores with is written back,
    // including the axes a matrix falls back to.
    let parsed = RiskModelDef::parse(&serde_json::to_string(&definition)?);
    let normalized = parsed.normalized();
    if let Value::Object(map) = &mut definition {
        map.insert("method".into(), serde_json::to_value(normalized.method)?);
        map.insert("factors".into(), serde_json::to_value(&normalized.factors)?);
        map.insert(
            "likelihood".into(),
            serde_json::to_value(normalized.likelihood_axis())?,
        );
        map.insert(
            "impact".into(),
            serde_json::to_value(normalized.impact_axis())?,
        );
        map.insert("bands".into(), serde_json::to_value(&normalized.bands)?);
    }
    let definition = serde_json::to_string(&definition)?;
    let is_default = req.is_default.unwrap_or(false);
    if is_default {
        crate::sql!("UPDATE risk_models SET is_default=FALSE WHERE organization_id=?")
            .bind(&ctx.organization_id)
            .execute(pool)
            .await?;
    }
    crate::sql!(
        "INSERT INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(req.name.trim())
    .bind(req.version.unwrap_or_else(|| "1.0.0".into()))
    .bind(&definition)
    .bind(is_default)
    .bind(&ts)
    .execute(pool)
    .await?;
    crate::sql_as!(
        RiskModel,
        "SELECT * FROM risk_models WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Points the organization at one model.
///
/// Any visible model can be chosen, including a seeded global one: an organization that wants the
/// platform's CVSS v3.1 or Likelihood × Impact ladder should be able to select it rather than
/// duplicate it. Selecting a global row leaves that row untouched — the global default is not the
/// organization's to change — and records the choice as an organization-scoped default.
pub async fn set_default_risk_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<RiskModel> {
    ctx.require(Permission::Admin)?;
    let visible =
        crate::sql_as!(RiskModel,
        "SELECT * FROM risk_models WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
    )
        .bind(id)
        .bind(&ctx.organization_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("risk_model".into()))?;
    let model = if visible.organization_id.is_some() {
        visible
    } else {
        // A global row is shared: copy it into the organization so promoting it cannot change
        // another tenant's fallback.
        let id = new_id();
        let ts = now();
        crate::sql!(
            "INSERT INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
             VALUES (?, ?, ?, ?, ?, FALSE, ?)",
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .bind(&visible.name)
        .bind(&visible.version)
        .bind(&visible.definition_json)
        .bind(&ts)
        .execute(pool)
        .await?;
        crate::sql_as!(
            RiskModel,
            "SELECT * FROM risk_models WHERE id=? AND organization_id=?"
        )
        .bind(&id)
        .bind(&ctx.organization_id)
        .fetch_one(pool)
        .await?
    };
    crate::sql!("UPDATE risk_models SET is_default=FALSE WHERE organization_id=?")
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    crate::sql!("UPDATE risk_models SET is_default=TRUE WHERE id=? AND organization_id=?")
        .bind(&model.id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk_model",
        Some(&model.id),
        "set_default",
        None,
        json!({
            "name": model.name,
            "version": model.version,
            // Whether this was selected from the global fallbacks, so an audit reader can tell the
            // two paths apart.
            "copied_from_global": model.id != id,
        }),
    )
    .await?;
    crate::sql_as!(
        RiskModel,
        "SELECT * FROM risk_models WHERE id=? AND organization_id=?"
    )
    .bind(&model.id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Renames an organization's own risk model, so a mistyped name is not permanent.
///
/// A global row is shared with every tenant, so `400` rather than editing it: the interface
/// promotes a global model by copying it, and the copy is what gets renamed.
pub async fn rename_risk_model(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
    name: &str,
) -> AppResult<RiskModel> {
    ctx.require(Permission::Admin)?;
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::Validation("risk model name is required".into()));
    }
    let existing = crate::sql_as!(RiskModel, "SELECT * FROM risk_models WHERE id=?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("risk_model".into()))?;
    if existing.organization_id.is_none() {
        return Err(AppError::Validation(
            "a global risk model cannot be renamed; select it to copy it into the organization first"
                .into(),
        ));
    }
    // Tenant context is checked at object level: the row exists, but it may belong to someone else.
    if existing.organization_id.as_deref() != Some(ctx.organization_id.as_str()) {
        return Err(AppError::NotFound("risk_model".into()));
    }
    crate::sql!("UPDATE risk_models SET name=? WHERE id=? AND organization_id=?")
        .bind(name)
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk_model",
        Some(id),
        "rename",
        None,
        json!({"from": existing.name, "to": name}),
    )
    .await?;
    crate::sql_as!(
        RiskModel,
        "SELECT * FROM risk_models WHERE id=? AND organization_id=?"
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Removes an organization's own risk model.
///
/// A model that is the organization default is refused rather than deleted: the default is what
/// every risk's band is read against, and removing it would silently move the organization to the
/// global fallback. Point the default somewhere else first.
pub async fn delete_risk_model(pool: &DbPool, ctx: &TenantCtx, id: &str) -> AppResult<()> {
    ctx.require(Permission::Admin)?;
    let existing = crate::sql_as!(RiskModel, "SELECT * FROM risk_models WHERE id=?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("risk_model".into()))?;
    if existing.organization_id.is_none() {
        return Err(AppError::Validation(
            "a global risk model cannot be deleted".into(),
        ));
    }
    if existing.organization_id.as_deref() != Some(ctx.organization_id.as_str()) {
        return Err(AppError::NotFound("risk_model".into()));
    }
    if existing.is_default.as_bool() {
        return Err(AppError::Validation(
            "this risk model is the organization default; point the default at another model first"
                .into(),
        ));
    }
    let removed = crate::sql!("DELETE FROM risk_models WHERE id=? AND organization_id=?")
        .bind(id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(AppError::NotFound("risk_model".into()));
    }
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "risk_model",
        Some(id),
        "delete",
        None,
        json!({"name": existing.name, "version": existing.version}),
    )
    .await?;
    Ok(())
}

pub async fn list_project_members(
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
) -> AppResult<Vec<crate::domain::ProjectMemberView>> {
    on_project(pool, ctx, project_id, Permission::ProjectRead).await?;
    let project: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM projects WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(project_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    Ok(sqlx::query_as(
        crate::db::translate(
            "SELECT pm.project_id, pm.user_id, pm.role_id,
                u.email AS email, u.display_name AS display_name, r.name AS role_name
         FROM project_members pm
         JOIN users u ON u.id = pm.user_id AND u.organization_id = ?
         JOIN roles r ON r.id = pm.role_id
         WHERE pm.project_id = ?
         ORDER BY u.email",
        )
        .as_ref(),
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
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
    req: AddProjectMember,
) -> AppResult<crate::domain::ProjectMemberView> {
    on_project(pool, ctx, project_id, Permission::Admin).await?;
    let project: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM projects WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(project_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    let user: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM users WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(&req.user_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = user.ok_or_else(|| AppError::NotFound("user".into()))?;
    let role: Option<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id FROM roles WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
        )
        .as_ref(),
    )
    .bind(&req.role_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = role.ok_or_else(|| AppError::NotFound("role".into()))?;
    crate::sql!(
        "INSERT INTO project_members (project_id, user_id, role_id) VALUES (?, ?, ?) ON CONFLICT(project_id, user_id) DO UPDATE SET role_id=excluded.role_id",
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
    pool: &DbPool,
    ctx: &TenantCtx,
    project_id: &str,
    user_id: &str,
) -> AppResult<()> {
    on_project(pool, ctx, project_id, Permission::Admin).await?;
    let project: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM projects WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(project_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = project.ok_or_else(|| AppError::NotFound("project".into()))?;
    let result = crate::sql!("DELETE FROM project_members WHERE project_id=? AND user_id=?")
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

pub async fn list_model_members(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<crate::domain::ModelMemberView>> {
    let _ = super::get_model(pool, ctx, model_id).await?;
    Ok(sqlx::query_as(
        crate::db::translate(
            "SELECT mm.model_id, mm.user_id, mm.role_id,
                u.email AS email, u.display_name AS display_name, r.name AS role_name
         FROM threat_model_members mm
         JOIN users u ON u.id = mm.user_id AND u.organization_id = ?
         JOIN roles r ON r.id = mm.role_id
         WHERE mm.model_id = ?
         ORDER BY u.email",
        )
        .as_ref(),
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddModelMember {
    pub user_id: String,
    pub role_id: String,
}

pub async fn add_model_member(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    req: AddModelMember,
) -> AppResult<crate::domain::ModelMemberView> {
    let model: Option<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT project_id FROM threat_models WHERE id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((project_id,)) = model else {
        return Err(AppError::NotFound("threat model".into()));
    };
    super::on_project(pool, ctx, &project_id, Permission::Admin).await?;
    let user: Option<(String,)> = sqlx::query_as(
        crate::db::translate("SELECT id FROM users WHERE id=? AND organization_id=?").as_ref(),
    )
    .bind(&req.user_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = user.ok_or_else(|| AppError::NotFound("user".into()))?;
    let role: Option<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT id FROM roles WHERE id=? AND (organization_id IS NULL OR organization_id=?)",
        )
        .as_ref(),
    )
    .bind(&req.role_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let _ = role.ok_or_else(|| AppError::NotFound("role".into()))?;
    crate::sql!(
        "INSERT INTO threat_model_members (model_id, user_id, role_id) VALUES (?, ?, ?) ON CONFLICT(model_id, user_id) DO UPDATE SET role_id=excluded.role_id",
    )
    .bind(model_id)
    .bind(&req.user_id)
    .bind(&req.role_id)
    .execute(pool)
    .await?;
    super::audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model_member",
        Some(model_id),
        "grant",
        None,
        json!({"user_id": req.user_id, "role_id": req.role_id}),
    )
    .await?;
    list_model_members(pool, ctx, model_id)
        .await?
        .into_iter()
        .find(|member| member.user_id == req.user_id)
        .ok_or_else(|| AppError::Internal("model member missing after grant".into()))
}

pub async fn remove_model_member(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    user_id: &str,
) -> AppResult<()> {
    let model: Option<(String,)> = sqlx::query_as(
        crate::db::translate(
            "SELECT project_id FROM threat_models WHERE id=? AND organization_id=?",
        )
        .as_ref(),
    )
    .bind(model_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?;
    let Some((project_id,)) = model else {
        return Err(AppError::NotFound("threat model".into()));
    };
    super::on_project(pool, ctx, &project_id, Permission::Admin).await?;
    let result = crate::sql!("DELETE FROM threat_model_members WHERE model_id=? AND user_id=?")
        .bind(model_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound("model member".into()));
    }
    super::audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model_member",
        Some(model_id),
        "revoke",
        None,
        json!({"user_id": user_id}),
    )
    .await?;
    Ok(())
}
