//! Threat Forge 2.0.0 application services: attack paths, agent, collab helpers, integrations.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::db::DbPool;
use crate::domain::{Finding, ModelReference, Permission, RemediationTask, TenantCtx};
use crate::engines::{agent as agent_engine, attack_path};
use crate::error::{AppError, AppResult};
use crate::ids::{new_id, now};
use crate::state::{AppState, PresenceEvent};

use super::{audit, canonical_for_model, get_model_for};

#[derive(Debug, Deserialize, ToSchema)]
pub struct AgentSessionCreate {
    pub title: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSessionView {
    pub id: String,
    pub model_id: String,
    pub mode: String,
    pub title: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AgentMessageRequest {
    pub content: String,
    /// Optional OpenAPI / Dockerfile / Kubernetes document for code-draft preview.
    pub code_blob: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentMessageView {
    pub id: String,
    pub session_id: String,
    pub role: String,
    pub content: String,
    pub tool_results: Option<Value>,
    pub created_at: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PresenceHeartbeat {
    pub action: Option<String>,
    pub selection: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct IntegrationConnectorCreate {
    pub kind: String,
    pub name: String,
    pub base_url: String,
    pub project_key: Option<String>,
    /// Reference name only — never a raw token. Operator stores the secret out of band.
    pub secret_ref: Option<String>,
    pub enabled: Option<bool>,
    pub config: Option<Value>,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct IntegrationConnector {
    pub id: String,
    pub organization_id: String,
    pub kind: String,
    pub name: String,
    pub base_url: String,
    pub project_key: Option<String>,
    pub secret_ref: Option<String>,
    pub enabled: i64,
    pub config_json: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrationDryRun {
    pub connector_id: String,
    pub kind: String,
    pub action: String,
    pub payload: Value,
    pub note: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrationIssueResult {
    pub connector_id: String,
    pub kind: String,
    pub action: String,
    pub issue_key: String,
    pub issue_url: String,
    pub reference_id: String,
    pub note: String,
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct IntegrationIssueUpdate {
    /// When several linked issues exist for this connector, pick one reference id.
    pub reference_id: Option<String>,
}

pub async fn attack_paths(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<attack_path::AttackPathReport> {
    let _model = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let canonical = canonical_for_model(pool, ctx, model_id).await?;
    Ok(attack_path::reason_attack_paths(&canonical, 50))
}

pub async fn create_agent_session(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    body: AgentSessionCreate,
) -> AppResult<AgentSessionView> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let id = new_id();
    let ts = now();
    let title = body.title.unwrap_or_else(|| "Local agent session".into());
    crate::sql!(
        "INSERT INTO agent_sessions (id, organization_id, model_id, created_by, mode, title, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'local', ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .bind(&ctx.user_id)
    .bind(&title)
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
        "agent_session_create",
        None,
        json!({ "session_id": id, "mode": "local" }),
    )
    .await?;
    Ok(AgentSessionView {
        id,
        model_id: model_id.to_string(),
        mode: "local".into(),
        title: Some(title),
        created_at: ts.clone(),
        updated_at: ts,
    })
}

pub async fn list_agent_sessions(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
) -> AppResult<Vec<AgentSessionView>> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let rows: Vec<(String, String, String, Option<String>, String, String)> = crate::sql_as!(
        (String, String, String, Option<String>, String, String),
        "SELECT id, model_id, mode, title, created_at, updated_at
         FROM agent_sessions
         WHERE organization_id=? AND model_id=?
         ORDER BY updated_at DESC",
    )
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, model_id, mode, title, created_at, updated_at)| AgentSessionView {
                id,
                model_id,
                mode,
                title,
                created_at,
                updated_at,
            },
        )
        .collect())
}

pub async fn agent_message(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    session_id: &str,
    body: AgentMessageRequest,
) -> AppResult<Vec<AgentMessageView>> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let owned: Option<String> = crate::sql_scalar!(
        "SELECT id FROM agent_sessions WHERE id=? AND organization_id=? AND model_id=?",
    )
    .bind(session_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_optional(pool)
    .await?;
    if owned.is_none() {
        return Err(AppError::NotFound("agent session".into()));
    }
    if body.content.trim().is_empty() {
        return Err(AppError::Validation("message content is required".into()));
    }

    let user_msg_id = new_id();
    let ts = now();
    crate::sql!(
        "INSERT INTO agent_messages (id, organization_id, session_id, role, content, tool_results_json, created_at)
         VALUES (?, ?, ?, 'user', ?, NULL, ?)",
    )
    .bind(&user_msg_id)
    .bind(&ctx.organization_id)
    .bind(session_id)
    .bind(&body.content)
    .bind(&ts)
    .execute(pool)
    .await?;

    let canonical = canonical_for_model(pool, ctx, model_id).await?;
    let turn = agent_engine::local_agent_turn(&canonical, &body.content, body.code_blob.as_deref());
    let tool_json = serde_json::to_string(&turn.tool_results)?;
    let assistant_id = new_id();
    let ts2 = now();
    crate::sql!(
        "INSERT INTO agent_messages (id, organization_id, session_id, role, content, tool_results_json, created_at)
         VALUES (?, ?, ?, 'assistant', ?, ?, ?)",
    )
    .bind(&assistant_id)
    .bind(&ctx.organization_id)
    .bind(session_id)
    .bind(&turn.reply)
    .bind(&tool_json)
    .bind(&ts2)
    .execute(pool)
    .await?;
    crate::sql!("UPDATE agent_sessions SET updated_at=? WHERE id=? AND organization_id=?")
        .bind(&ts2)
        .bind(session_id)
        .bind(&ctx.organization_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "threat_model",
        Some(model_id),
        "agent_message",
        None,
        json!({ "session_id": session_id, "mode": turn.mode }),
    )
    .await?;

    Ok(vec![
        AgentMessageView {
            id: user_msg_id,
            session_id: session_id.to_string(),
            role: "user".into(),
            content: body.content,
            tool_results: None,
            created_at: ts,
        },
        AgentMessageView {
            id: assistant_id,
            session_id: session_id.to_string(),
            role: "assistant".into(),
            content: turn.reply,
            tool_results: serde_json::from_str(&tool_json).ok(),
            created_at: ts2,
        },
    ])
}

pub async fn list_agent_messages(
    pool: &DbPool,
    ctx: &TenantCtx,
    model_id: &str,
    session_id: &str,
) -> AppResult<Vec<AgentMessageView>> {
    let _ = get_model_for(pool, ctx, model_id, Permission::ModelRead).await?;
    let owned: Option<String> = crate::sql_scalar!(
        "SELECT id FROM agent_sessions WHERE id=? AND organization_id=? AND model_id=?",
    )
    .bind(session_id)
    .bind(&ctx.organization_id)
    .bind(model_id)
    .fetch_optional(pool)
    .await?;
    if owned.is_none() {
        return Err(AppError::NotFound("agent session".into()));
    }
    let rows: Vec<(String, String, String, String, Option<String>, String)> = crate::sql_as!(
        (String, String, String, String, Option<String>, String),
        "SELECT id, session_id, role, content, tool_results_json, created_at
         FROM agent_messages
         WHERE organization_id=? AND session_id=?
         ORDER BY created_at",
    )
    .bind(&ctx.organization_id)
    .bind(session_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, session_id, role, content, tool_results_json, created_at)| AgentMessageView {
                id,
                session_id,
                role,
                content,
                tool_results: tool_results_json.and_then(|s| serde_json::from_str(&s).ok()),
                created_at,
            },
        )
        .collect())
}

pub fn presence_heartbeat(
    state: &AppState,
    ctx: &TenantCtx,
    model_id: &str,
    body: PresenceHeartbeat,
) -> PresenceEvent {
    let action = body.action.unwrap_or_else(|| "view".into());
    let event = PresenceEvent {
        model_id: model_id.to_string(),
        user_id: ctx.user_id.clone(),
        display_name: body.display_name.unwrap_or_else(|| ctx.user_id.clone()),
        action,
        selection: body.selection,
        at: now(),
    };
    state.presence.heartbeat(event.clone());
    event
}

pub fn presence_roster(state: &AppState, model_id: &str) -> Vec<PresenceEvent> {
    state.presence.roster_for(model_id)
}

pub async fn create_connector(
    pool: &DbPool,
    ctx: &TenantCtx,
    body: IntegrationConnectorCreate,
) -> AppResult<IntegrationConnector> {
    if !ctx.has(Permission::Admin) {
        return Err(AppError::Forbidden);
    }
    let kind = body.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "jira" | "gitlab") {
        return Err(AppError::Validation("kind must be jira or gitlab".into()));
    }
    if body.base_url.trim().is_empty() || body.name.trim().is_empty() {
        return Err(AppError::Validation(
            "name and base_url are required".into(),
        ));
    }
    let id = new_id();
    let ts = now();
    let config = body.config.unwrap_or_else(|| json!({}));
    let enabled = if body.enabled.unwrap_or(true) { 1 } else { 0 };
    crate::sql!(
        "INSERT INTO integration_connectors
         (id, organization_id, kind, name, base_url, project_key, secret_ref, enabled, config_json, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(&kind)
    .bind(body.name.trim())
    .bind(body.base_url.trim())
    .bind(&body.project_key)
    .bind(&body.secret_ref)
    .bind(enabled)
    .bind(config.to_string())
    .bind(&ctx.user_id)
    .bind(&ts)
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "organization",
        Some(&ctx.organization_id),
        "integration_connector_create",
        None,
        json!({ "connector_id": id, "kind": kind }),
    )
    .await?;
    get_connector(pool, ctx, &id).await
}

pub async fn list_connectors(
    pool: &DbPool,
    ctx: &TenantCtx,
) -> AppResult<Vec<IntegrationConnector>> {
    if !ctx.has(Permission::Admin) && !ctx.has(Permission::ModelRead) {
        return Err(AppError::Forbidden);
    }
    crate::sql_as!(
        IntegrationConnector,
        "SELECT * FROM integration_connectors WHERE organization_id=? ORDER BY created_at",
    )
    .bind(&ctx.organization_id)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

pub async fn get_connector(
    pool: &DbPool,
    ctx: &TenantCtx,
    id: &str,
) -> AppResult<IntegrationConnector> {
    crate::sql_as!(
        IntegrationConnector,
        "SELECT * FROM integration_connectors WHERE id=? AND organization_id=?",
    )
    .bind(id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("integration connector".into()))
}

pub async fn dry_run_finding_issue(
    pool: &DbPool,
    ctx: &TenantCtx,
    connector_id: &str,
    finding_id: &str,
) -> AppResult<IntegrationDryRun> {
    let connector = get_connector(pool, ctx, connector_id).await?;
    let finding: Finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?",
    )
    .bind(finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;

    let payload = match connector.kind.as_str() {
        "jira" => json!({
            "fields": {
                "project": { "key": connector.project_key },
                "summary": finding.title,
                "description": format!(
                    "Threat Forge finding {}
Severity: {}
Status: {}

{}",
                    finding.id,
                    finding.severity,
                    finding.status,
                    finding.source
                ),
                "issuetype": { "name": "Task" },
                "labels": ["threat-forge", "finding"]
            }
        }),
        "gitlab" => json!({
            "title": finding.title,
            "description": format!(
                "Threat Forge finding {}
Severity: {}
Status: {}

{}",
                finding.id,
                finding.severity,
                finding.status,
                finding.source
            ),
            "labels": "threat-forge,finding"
        }),
        other => {
            return Err(AppError::Validation(format!("unsupported kind: {other}")));
        }
    };

    Ok(IntegrationDryRun {
        connector_id: connector.id,
        kind: connector.kind,
        action: "create_issue".into(),
        payload,
        note: "Dry-run only. Live create requires operator-supplied credentials at runtime; secret_ref is never sent here.".into(),
    })
}

pub async fn dry_run_remediation_issue(
    pool: &DbPool,
    ctx: &TenantCtx,
    connector_id: &str,
    remediation_id: &str,
) -> AppResult<IntegrationDryRun> {
    let connector = get_connector(pool, ctx, connector_id).await?;
    let task: RemediationTask = crate::sql_as!(
        RemediationTask,
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(remediation_id)
    .bind(&ctx.organization_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;

    let payload = match connector.kind.as_str() {
        "jira" => json!({
            "fields": {
                "project": { "key": connector.project_key },
                "summary": task.title,
                "description": format!("Threat Forge remediation {}
        Status: {}", task.id, task.status),
                "issuetype": { "name": "Task" },
                "labels": ["threat-forge", "remediation"]
            }
        }),
        "gitlab" => json!({
            "title": task.title,
            "description": format!("Threat Forge remediation {}
        Status: {}", task.id, task.status),
            "labels": "threat-forge,remediation"
        }),
        other => {
            return Err(AppError::Validation(format!("unsupported kind: {other}")));
        }
    };

    Ok(IntegrationDryRun {
        connector_id: connector.id,
        kind: connector.kind,
        action: "create_issue".into(),
        payload,
        note: "Dry-run only. Live create requires operator-supplied credentials at runtime.".into(),
    })
}

pub async fn create_finding_issue(
    state: &AppState,
    ctx: &TenantCtx,
    connector_id: &str,
    finding_id: &str,
) -> AppResult<IntegrationIssueResult> {
    let connector = get_connector(&state.pool, ctx, connector_id).await?;
    if connector.enabled == 0 {
        return Err(AppError::Validation("connector is disabled".into()));
    }
    let finding: Finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?",
    )
    .bind(finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    // Authorize the model write before any remote issue is opened, so a caller
    // who cannot store the link cannot create an issue that is then lost.
    let _ =
        super::get_model_for(&state.pool, ctx, &finding.model_id, Permission::ModelWrite).await?;

    let description = format!(
        "Threat Forge finding {}
Severity: {}
Status: {}

{}",
        finding.id, finding.severity, finding.status, finding.source
    );
    let created = state
        .issue_client
        .create_issue(
            connector.secret_ref.as_deref(),
            crate::integrations::IssueCreateRequest {
                kind: connector.kind.clone(),
                base_url: connector.base_url.clone(),
                project_key: connector.project_key.clone(),
                secret: String::new(),
                summary: finding.title.clone(),
                description,
                labels: vec!["threat-forge".into(), "finding".into()],
            },
        )
        .await
        .map_err(map_issue_err)?;

    let reference = super::create_reference(
        &state.pool,
        ctx,
        &finding.model_id,
        super::CreateReference {
            related_type: "finding".into(),
            related_id: finding.id.clone(),
            title: format!("{} ({})", created.key, connector.kind),
            url: created.url.clone(),
        },
    )
    .await?;

    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "finding",
        Some(&finding.id),
        "integration_issue_create",
        None,
        json!({
            "connector_id": connector.id,
            "kind": connector.kind,
            "issue_key": created.key,
            "secret_ref": connector.secret_ref,
            "reference_id": reference.id,
        }),
    )
    .await?;

    Ok(IntegrationIssueResult {
        connector_id: connector.id,
        kind: connector.kind,
        action: "create_issue".into(),
        issue_key: created.key,
        issue_url: created.url,
        reference_id: reference.id,
        note: "Issue created remotely; link stored as a model reference on the finding.".into(),
    })
}

pub async fn create_remediation_issue(
    state: &AppState,
    ctx: &TenantCtx,
    connector_id: &str,
    remediation_id: &str,
) -> AppResult<IntegrationIssueResult> {
    let connector = get_connector(&state.pool, ctx, connector_id).await?;
    if connector.enabled == 0 {
        return Err(AppError::Validation("connector is disabled".into()));
    }
    let task: RemediationTask = crate::sql_as!(
        RemediationTask,
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(remediation_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;

    let finding: Finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?",
    )
    .bind(&task.finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let _ =
        super::get_model_for(&state.pool, ctx, &finding.model_id, Permission::ModelWrite).await?;

    let description = format!(
        "Threat Forge remediation {}
Status: {}
Finding: {}",
        task.id, task.status, finding.id
    );
    let created = state
        .issue_client
        .create_issue(
            connector.secret_ref.as_deref(),
            crate::integrations::IssueCreateRequest {
                kind: connector.kind.clone(),
                base_url: connector.base_url.clone(),
                project_key: connector.project_key.clone(),
                secret: String::new(),
                summary: task.title.clone(),
                description,
                labels: vec!["threat-forge".into(), "remediation".into()],
            },
        )
        .await
        .map_err(map_issue_err)?;

    let reference = super::create_reference(
        &state.pool,
        ctx,
        &finding.model_id,
        super::CreateReference {
            related_type: "remediation".into(),
            related_id: task.id.clone(),
            title: format!("{} ({})", created.key, connector.kind),
            url: created.url.clone(),
        },
    )
    .await?;

    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "remediation",
        Some(&task.id),
        "integration_issue_create",
        None,
        json!({
            "connector_id": connector.id,
            "kind": connector.kind,
            "issue_key": created.key,
            "secret_ref": connector.secret_ref,
            "reference_id": reference.id,
        }),
    )
    .await?;

    Ok(IntegrationIssueResult {
        connector_id: connector.id,
        kind: connector.kind,
        action: "create_issue".into(),
        issue_key: created.key,
        issue_url: created.url,
        reference_id: reference.id,
        note: "Issue created remotely; link stored as a model reference on the remediation.".into(),
    })
}

fn linked_issue_references(
    refs: &[ModelReference],
    related_type: &str,
    related_id: &str,
    kind: &str,
    base_url: &str,
) -> Vec<ModelReference> {
    refs.iter()
        .filter(|r| {
            r.related_type == related_type
                && r.related_id == related_id
                && crate::integrations::is_connector_issue_reference(
                    r.title.as_deref(),
                    r.url.as_deref(),
                    kind,
                    base_url,
                )
        })
        .cloned()
        .collect()
}

fn select_linked_reference(
    refs: Vec<ModelReference>,
    reference_id: Option<&str>,
) -> AppResult<ModelReference> {
    if refs.is_empty() {
        return Err(AppError::Validation(
            "no linked issue for this finding or remediation on the selected connector; create an issue first"
                .into(),
        ));
    }
    if let Some(id) = reference_id.map(str::trim).filter(|s| !s.is_empty()) {
        return refs.into_iter().find(|r| r.id == id).ok_or_else(|| {
            AppError::Validation(
                "reference_id is not a linked issue for this connector on the selected record"
                    .into(),
            )
        });
    }
    if refs.len() == 1 {
        return Ok(refs.into_iter().next().expect("len checked"));
    }
    let choices: Vec<String> = refs
        .iter()
        .map(|r| {
            format!(
                "{} ({})",
                r.id,
                r.title.clone().unwrap_or_else(|| "untitled".into())
            )
        })
        .collect();
    Err(AppError::Validation(format!(
        "several linked issues exist; pass reference_id to choose one: {}",
        choices.join(", ")
    )))
}

fn resolve_issue_id_for_connector(kind: &str, reference: &ModelReference) -> AppResult<String> {
    match kind {
        "jira" => crate::integrations::resolve_jira_issue_id(
            reference.url.as_deref(),
            reference.title.as_deref(),
        )
        .map_err(map_issue_err),
        "gitlab" => crate::integrations::resolve_gitlab_issue_iid(
            reference.url.as_deref(),
            reference.title.as_deref(),
        )
        .map_err(map_issue_err),
        other => Err(AppError::Validation(format!("unsupported kind: {other}"))),
    }
}

pub async fn update_finding_issue(
    state: &AppState,
    ctx: &TenantCtx,
    connector_id: &str,
    finding_id: &str,
    body: IntegrationIssueUpdate,
) -> AppResult<IntegrationIssueResult> {
    let connector = get_connector(&state.pool, ctx, connector_id).await?;
    if connector.enabled == 0 {
        return Err(AppError::Validation("connector is disabled".into()));
    }
    let finding: Finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?",
    )
    .bind(finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    // Authorize the model write before any remote call.
    let _ =
        super::get_model_for(&state.pool, ctx, &finding.model_id, Permission::ModelWrite).await?;

    let refs = super::list_references(&state.pool, ctx, &finding.model_id).await?;
    let linked = linked_issue_references(
        &refs,
        "finding",
        &finding.id,
        &connector.kind,
        &connector.base_url,
    );
    let reference = select_linked_reference(linked, body.reference_id.as_deref())?;
    let issue_id = resolve_issue_id_for_connector(&connector.kind, &reference)?;

    let description = format!(
        "Threat Forge finding {}\nSeverity: {}\nStatus: {}\n\n{}",
        finding.id, finding.severity, finding.status, finding.source
    );
    let updated = state
        .issue_client
        .update_issue(
            connector.secret_ref.as_deref(),
            crate::integrations::IssueUpdateRequest {
                kind: connector.kind.clone(),
                base_url: connector.base_url.clone(),
                project_key: connector.project_key.clone(),
                secret: String::new(),
                summary: finding.title.clone(),
                description,
                issue_id,
            },
        )
        .await
        .map_err(map_issue_err)?;

    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "finding",
        Some(&finding.id),
        "integration_issue_update",
        None,
        json!({
            "connector_id": connector.id,
            "kind": connector.kind,
            "issue_key": updated.key,
            "secret_ref": connector.secret_ref,
            "reference_id": reference.id,
        }),
    )
    .await?;

    Ok(IntegrationIssueResult {
        connector_id: connector.id,
        kind: connector.kind,
        action: "update_issue".into(),
        issue_key: updated.key,
        issue_url: reference.url.clone().unwrap_or(updated.url),
        reference_id: reference.id,
        note: "Issue updated remotely; existing model reference reused.".into(),
    })
}

pub async fn update_remediation_issue(
    state: &AppState,
    ctx: &TenantCtx,
    connector_id: &str,
    remediation_id: &str,
    body: IntegrationIssueUpdate,
) -> AppResult<IntegrationIssueResult> {
    let connector = get_connector(&state.pool, ctx, connector_id).await?;
    if connector.enabled == 0 {
        return Err(AppError::Validation("connector is disabled".into()));
    }
    let task: RemediationTask = crate::sql_as!(
        RemediationTask,
        "SELECT * FROM remediation_tasks WHERE id=? AND organization_id=?",
    )
    .bind(remediation_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("remediation task".into()))?;

    let finding: Finding = crate::sql_as!(
        Finding,
        "SELECT * FROM findings WHERE id=? AND organization_id=?",
    )
    .bind(&task.finding_id)
    .bind(&ctx.organization_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("finding".into()))?;
    let _ =
        super::get_model_for(&state.pool, ctx, &finding.model_id, Permission::ModelWrite).await?;

    let refs = super::list_references(&state.pool, ctx, &finding.model_id).await?;
    let linked = linked_issue_references(
        &refs,
        "remediation",
        &task.id,
        &connector.kind,
        &connector.base_url,
    );
    let reference = select_linked_reference(linked, body.reference_id.as_deref())?;
    let issue_id = resolve_issue_id_for_connector(&connector.kind, &reference)?;

    let description = format!(
        "Threat Forge remediation {}\nStatus: {}\nFinding: {}",
        task.id, task.status, finding.id
    );
    let updated = state
        .issue_client
        .update_issue(
            connector.secret_ref.as_deref(),
            crate::integrations::IssueUpdateRequest {
                kind: connector.kind.clone(),
                base_url: connector.base_url.clone(),
                project_key: connector.project_key.clone(),
                secret: String::new(),
                summary: task.title.clone(),
                description,
                issue_id,
            },
        )
        .await
        .map_err(map_issue_err)?;

    audit(
        &state.pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "remediation",
        Some(&task.id),
        "integration_issue_update",
        None,
        json!({
            "connector_id": connector.id,
            "kind": connector.kind,
            "issue_key": updated.key,
            "secret_ref": connector.secret_ref,
            "reference_id": reference.id,
        }),
    )
    .await?;

    Ok(IntegrationIssueResult {
        connector_id: connector.id,
        kind: connector.kind,
        action: "update_issue".into(),
        issue_key: updated.key,
        issue_url: reference.url.clone().unwrap_or(updated.url),
        reference_id: reference.id,
        note: "Issue updated remotely; existing model reference reused.".into(),
    })
}

fn map_issue_err(err: crate::integrations::IssueClientError) -> AppError {
    use crate::integrations::IssueClientError;
    match err {
        IssueClientError::MissingCredential(_) => AppError::Validation(err.to_string()),
        IssueClientError::Unsupported(msg) => AppError::Validation(msg),
        IssueClientError::Remote(msg) => AppError::BadRequest(msg),
    }
}

/// Strip credentials from webhook header maps before persistence.
/// Authorization, cookies, and common token/secret header names become `[redacted]`.
pub fn redact_webhook_headers(headers: &Value) -> Value {
    let Value::Object(map) = headers else {
        return headers.clone();
    };
    let mut out = serde_json::Map::new();
    for (key, value) in map {
        if sensitive_header_name(key) {
            out.insert(key.clone(), Value::String("[redacted]".into()));
        } else {
            out.insert(key.clone(), value.clone());
        }
    }
    Value::Object(out)
}

fn sensitive_header_name(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(
        n.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-amz-security-token"
    ) || n.contains("token")
        || n.contains("secret")
        || n.contains("password")
        || n.ends_with("-key")
}

pub async fn record_webhook(
    pool: &DbPool,
    ctx: &TenantCtx,
    connector_id: Option<&str>,
    kind: &str,
    headers: Value,
    body: Value,
) -> AppResult<Value> {
    if let Some(id) = connector_id {
        let _ = get_connector(pool, ctx, id).await?;
    }
    let id = new_id();
    let ts = now();
    let safe_headers = redact_webhook_headers(&headers);
    crate::sql!(
        "INSERT INTO integration_webhook_events
         (id, organization_id, connector_id, kind, headers_json, body_json, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'received', ?)",
    )
    .bind(&id)
    .bind(&ctx.organization_id)
    .bind(connector_id)
    .bind(kind)
    .bind(safe_headers.to_string())
    .bind(body.to_string())
    .bind(&ts)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(&ctx.organization_id),
        Some(&ctx.user_id),
        "integration",
        connector_id,
        "webhook_received",
        None,
        json!({ "event_id": id, "kind": kind }),
    )
    .await?;
    Ok(json!({ "id": id, "status": "received", "created_at": ts }))
}

#[cfg(test)]
mod tests {
    use super::redact_webhook_headers;
    use serde_json::json;

    #[test]
    fn redacts_authorization_and_cookies() {
        let raw = json!({
            "Authorization": "Bearer super-secret",
            "Cookie": "tf_session=abc",
            "X-Api-Key": "key-123",
            "X-Request-Id": "req-1",
            "Content-Type": "application/json"
        });
        let safe = redact_webhook_headers(&raw);
        assert_eq!(safe["Authorization"], "[redacted]");
        assert_eq!(safe["Cookie"], "[redacted]");
        assert_eq!(safe["X-Api-Key"], "[redacted]");
        assert_eq!(safe["X-Request-Id"], "req-1");
        assert_eq!(safe["Content-Type"], "application/json");
    }

    #[test]
    fn redacts_case_insensitive_token_headers() {
        let raw = json!({
            "x-Auth-Token": "t",
            "My-Secret-Header": "s",
            "User-Agent": "curl"
        });
        let safe = redact_webhook_headers(&raw);
        assert_eq!(safe["x-Auth-Token"], "[redacted]");
        assert_eq!(safe["My-Secret-Header"], "[redacted]");
        assert_eq!(safe["User-Agent"], "curl");
    }
}
