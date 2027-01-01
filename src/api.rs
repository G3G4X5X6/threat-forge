use std::convert::Infallible;

use axum::extract::{FromRequestParts, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;

use crate::application::{
    self, ArchitectureWrite, ChangePassword, CreateAsset, CreateComment, CreateControl,
    CreateDataObject, CreateEvidence, CreateModel, CreateProject, CreateReference, CreateReport,
    CreateRisk, CreateRuleException, CreateScenario, CreateThreat, EmailVerifyConfirm, ImportSarif,
    LinkControlThreat, LoginRequest, MfaCode, MfaDisable, MfaVerify, PasswordResetConfirm,
    PasswordResetRequest, PatchAsset, PatchControl, PatchDataObject, PatchFinding, PatchModel,
    PatchProject, PatchRiskStatus, PatchRuleException, PatchScenario, PatchThreat, ReviewAction,
    RiskOverride, RiskTreat, SetupRequest, UploadEvidenceMeta, VerifyControl,
};
use crate::domain::{AuthUser, TenantCtx};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

const SESSION_COOKIE: &str = "tf_session";

#[derive(OpenApi)]
#[openapi(
    paths(
        health,
        setup_status,
        setup,
        login,
        verify_mfa,
        mfa_status,
        mfa_enroll,
        mfa_confirm,
        mfa_disable,
        me,
        list_projects,
        create_project,
        get_architecture,
        put_architecture,
        validate_model,
        analyze_model,
        list_candidates,
        list_candidates_inbox,
        list_controls_inbox,
        list_risks_inbox,
        accept_candidate,
        patch_candidate,
        bulk_review_candidates,
        put_analysis_policy,
        import_model,
        get_import_draft,
        commit_import_draft,
        discard_import_draft,
        dashboard,
        list_tokens,
        create_token,
        list_templates,
        list_plugins,
        list_revisions,
        list_snapshots,
        create_snapshot,
        list_remediation,
        list_roles,
        list_risk_models,
        get_diagram,
        get_attack_catalog,
        put_attack_catalog,
        attack_coverage,
        attack_navigator,
        attack_paths,
        create_agent_session,
        list_agent_sessions,
        agent_message,
        list_agent_messages,
        presence_heartbeat,
        list_presence,
        collab_events,
        list_connectors,
        create_connector,
        dry_run_finding,
        dry_run_remediation,
        create_finding_issue,
        create_remediation_issue,
        update_finding_issue,
        update_remediation_issue,
        integration_webhook,
        import_sarif_findings,
        export_findings_sarif,
        get_report_pdf,
        patch_risk_status,
        create_risk,
        preview_risk_score,
        create_scenario,
        create_rule_exception,
        delete_rule_exception,
        update_rule_exception,
        add_model_member,
        list_risk_treatments,
        list_control_verifications,
        patch_control,
        list_control_threats,
        link_control_threat,
        delete_threat,
        delete_scenario,
        delete_risk,
        delete_control,
        delete_finding,
        delete_evidence,
        delete_remediation,
        create_threat,
        treatment_coverage,
        release_gate,
        remodel_signals,
        list_security_requirements,
        create_security_requirement,
        patch_security_requirement,
        delete_security_requirement,
        verify_security_requirement,
        requirement_coverage,
        list_team_members,
        remove_team_member,
        openapi,
        job_events,
        add_project_member,
        add_team_member,
        analysis_events,
        apply_template,
        change_password,
        create_asset,
        create_comment,
        create_control,
        create_data_object,
        create_evidence,
        create_library_item,
        create_model,
        create_reference,
        create_remediation,
        create_report,
        create_risk_model,
        create_role,
        create_rule_version,
        create_taxonomy_item,
        create_team,
        delete_asset,
        delete_comment,
        delete_data_object,
        delete_model,
        delete_project,
        delete_reference,
        delete_report_template,
        diff_revisions,
        download_evidence_content,
        email_verification_confirm,
        email_verification_request,
        export_model,
        get_job,
        get_model,
        get_project,
        get_report,
        get_retention_policy,
        get_run,
        invite_user,
        list_assets,
        list_audit,
        list_comments,
        list_control_catalog,
        list_control_packs,
        list_controls,
        list_data_objects,
        list_evidence,
        list_findings,
        list_findings_inbox,
        list_libraries,
        list_model_activity,
        list_model_audit,
        list_model_members,
        list_models,
        list_permissions,
        list_project_members,
        list_references,
        list_remediation_inbox,
        list_report_templates,
        list_reports,
        list_risks,
        list_rule_exceptions,
        list_rule_packs,
        list_rule_versions,
        list_run_results,
        list_runs,
        list_scenarios,
        list_taxonomy,
        list_teams,
        list_threats,
        list_users,
        lock_model,
        logout,
        logout_all,
        get_gate_policy,
        put_gate_policy,
        override_risk,
        password_reset_confirm,
        password_reset_request,
        patch_asset,
        rescore_risk,
        rename_risk_model,
        delete_risk_model,
        patch_data_object,
        patch_finding,
        patch_model,
        patch_project,
        patch_remediation,
        patch_scenario,
        patch_threat,
        publish_rule_version,
        purge_retention,
        reject_candidate,
        remove_model_member,
        remove_project_member,
        rename_organization,
        restore_snapshot,
        revoke_token,
        search,
        set_default_risk_model,
        simulate_rule,
        suppress_candidate,
        transition_model,
        treat_risk,
        unlock_model,
        update_retention_policy,
        upload_evidence,
        upsert_report_template,
        verify_control,
    ),
    tags((name = "threat-forge", description = "Threat Forge API"))
)]
pub struct ApiDoc;

pub fn router(state: AppState) -> Router {
    let mut api = Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(openapi))
        .route("/setup/status", get(setup_status))
        .route("/setup", post(setup))
        .route("/auth/login", post(login))
        .route("/auth/mfa", get(mfa_status))
        .route("/auth/mfa/verify", post(verify_mfa))
        .route("/auth/mfa/enroll", post(mfa_enroll))
        .route("/auth/mfa/confirm", post(mfa_confirm))
        .route("/auth/mfa/disable", post(mfa_disable))
        .route("/auth/logout", post(logout))
        .route("/auth/logout-all", post(logout_all))
        .route("/auth/me", get(me))
        .route("/auth/change-password", post(change_password))
        .route("/auth/password-reset/request", post(password_reset_request))
        .route("/auth/password-reset/confirm", post(password_reset_confirm))
        .route(
            "/auth/email-verification/request",
            post(email_verification_request),
        )
        .route(
            "/auth/email-verification/confirm",
            post(email_verification_confirm),
        )
        .route("/projects", get(list_projects).post(create_project))
        .route(
            "/projects/{id}",
            get(get_project).patch(patch_project).delete(delete_project),
        )
        .route(
            "/projects/{id}/threat-models",
            get(list_models).post(create_model),
        )
        .route(
            "/threat-models/{id}",
            get(get_model).patch(patch_model).delete(delete_model),
        )
        .route(
            "/threat-models/{id}/members",
            get(list_model_members).post(add_model_member),
        )
        .route(
            "/threat-models/{id}/members/{user_id}",
            delete(remove_model_member),
        )
        .route("/threat-models/{id}/lock", post(lock_model))
        .route("/threat-models/{id}/unlock", post(unlock_model))
        .route(
            "/threat-models/{id}/architecture",
            get(get_architecture).put(put_architecture),
        )
        .route("/threat-models/{id}/validate", post(validate_model))
        .route("/threat-models/{id}/analyze", post(analyze_model))
        .route(
            "/threat-models/{id}/analysis-policy",
            axum::routing::put(put_analysis_policy),
        )
        .route("/threat-models/{id}/analysis-runs", get(list_runs))
        .route("/threat-models/{id}/candidates", get(list_candidates))
        .route(
            "/threat-models/{id}/threats",
            get(list_threats).post(create_threat),
        )
        .route(
            "/threats/{id}",
            axum::routing::patch(patch_threat).delete(delete_threat),
        )
        .route(
            "/threat-models/{id}/scenarios",
            get(list_scenarios).post(create_scenario),
        )
        .route(
            "/threat-models/{id}/rule-exceptions",
            get(list_rule_exceptions).post(create_rule_exception),
        )
        .route(
            "/rule-exceptions/{id}",
            delete(delete_rule_exception).patch(update_rule_exception),
        )
        .route(
            "/scenarios/{id}",
            axum::routing::patch(patch_scenario).delete(delete_scenario),
        )
        .route(
            "/threat-models/{id}/risks",
            get(list_risks).post(create_risk),
        )
        .route(
            "/threat-models/{id}/risk-score-preview",
            post(preview_risk_score),
        )
        .route(
            "/threat-models/{id}/treatment-coverage",
            get(treatment_coverage),
        )
        .route("/threat-models/{id}/release-gate", get(release_gate))
        .route("/threat-models/{id}/remodel-signals", get(remodel_signals))
        .route(
            "/threat-models/{id}/security-requirements",
            get(list_security_requirements).post(create_security_requirement),
        )
        .route(
            "/security-requirements/{id}",
            axum::routing::patch(patch_security_requirement).delete(delete_security_requirement),
        )
        .route(
            "/security-requirements/{id}/verify",
            post(verify_security_requirement),
        )
        .route(
            "/threat-models/{id}/requirements-coverage",
            get(requirement_coverage),
        )
        .route(
            "/threat-models/{id}/controls",
            get(list_controls).post(create_control),
        )
        .route("/threat-models/{id}/findings", get(list_findings))
        .route(
            "/findings/{id}",
            axum::routing::patch(patch_finding).delete(delete_finding),
        )
        .route("/candidates", get(list_candidates_inbox))
        .route("/controls", get(list_controls_inbox))
        .route("/risks", get(list_risks_inbox))
        .route("/findings", get(list_findings_inbox))
        .route("/remediation", get(list_remediation_inbox))
        .route(
            "/threat-models/{id}/evidence",
            get(list_evidence).post(create_evidence),
        )
        .route(
            "/threat-models/{id}/references",
            get(list_references).post(create_reference),
        )
        .route("/references/{id}", delete(delete_reference))
        .route("/threat-models/{id}/evidence/upload", post(upload_evidence))
        .route("/evidence/{id}/content", get(download_evidence_content))
        .route("/evidence/{id}", delete(delete_evidence))
        .route(
            "/threat-models/{id}/assets",
            get(list_assets).post(create_asset),
        )
        .route(
            "/threat-models/{id}/data-objects",
            get(list_data_objects).post(create_data_object),
        )
        .route("/audit-events", get(list_audit))
        .route(
            "/threat-models/{id}/comments",
            get(list_comments).post(create_comment),
        )
        .route("/comments/{id}", delete(delete_comment))
        .route("/threat-models/{id}/activity", get(list_model_activity))
        .route("/threat-models/{id}/audit", get(list_model_audit))
        .route("/rule-packs", get(list_rule_packs))
        .route("/dashboard", get(dashboard))
        .route("/users", get(list_users).post(invite_user))
        .route("/teams", get(list_teams).post(create_team))
        .route("/roles", get(list_roles).post(create_role))
        .route("/permissions", get(list_permissions))
        .route(
            "/risk-models",
            get(list_risk_models).post(create_risk_model),
        )
        .route("/risk-models/{id}/default", post(set_default_risk_model))
        .route(
            "/risk-models/{id}",
            axum::routing::patch(rename_risk_model).delete(delete_risk_model),
        )
        .route(
            "/projects/{id}/members",
            get(list_project_members).post(add_project_member),
        )
        .route(
            "/projects/{id}/members/{user_id}",
            delete(remove_project_member),
        )
        .route(
            "/teams/{id}/members",
            get(list_team_members).post(add_team_member),
        )
        .route("/teams/{id}/members/{user_id}", delete(remove_team_member))
        .route("/api-tokens", get(list_tokens).post(create_token))
        .route("/api-tokens/{id}", delete(revoke_token))
        .route("/libraries", get(list_libraries).post(create_library_item))
        .route("/control-catalog", get(list_control_catalog))
        .route("/control-packs", get(list_control_packs))
        .route("/taxonomy", get(list_taxonomy).post(create_taxonomy_item))
        .route("/search", get(search))
        .route("/templates", get(list_templates))
        .route("/report-templates", get(list_report_templates))
        .route(
            "/report-templates/{kind}/{format}",
            axum::routing::put(upsert_report_template).delete(delete_report_template),
        )
        .route(
            "/retention-policy",
            get(get_retention_policy).put(update_retention_policy),
        )
        .route("/retention-policy/purge", post(purge_retention))
        .route("/plugins", get(list_plugins))
        .route(
            "/rule-versions",
            get(list_rule_versions).post(create_rule_version),
        )
        .route("/rule-versions/{id}/publish", post(publish_rule_version))
        .route("/rules/simulate", post(simulate_rule))
        .route("/organization", axum::routing::patch(rename_organization))
        .route("/threat-models/{id}/revisions", get(list_revisions))
        .route(
            "/threat-models/{id}/snapshots",
            get(list_snapshots).post(create_snapshot),
        )
        .route("/threat-models/{id}/diff", get(diff_revisions))
        .route("/threat-models/{id}/transition", post(transition_model))
        .route(
            "/threat-models/{id}/gate-policy",
            get(get_gate_policy).put(put_gate_policy),
        )
        .route(
            "/threat-models/{id}/remediation",
            get(list_remediation).post(create_remediation),
        )
        .route("/threat-models/{id}/apply-template", post(apply_template))
        .route(
            "/threat-models/{id}/reports",
            get(list_reports).post(create_report),
        )
        .route("/snapshots/{id}/restore", post(restore_snapshot))
        .route(
            "/remediation/{id}",
            axum::routing::patch(patch_remediation).delete(delete_remediation),
        )
        .route("/threat-models/{id}/export", get(export_model))
        .route("/threat-models/{id}/diagram", get(get_diagram))
        .route("/threat-models/{id}/import", post(import_model))
        .route(
            "/threat-models/{id}/import-draft",
            get(get_import_draft).delete(discard_import_draft),
        )
        .route(
            "/threat-models/{id}/import-draft/commit",
            post(commit_import_draft),
        )
        .route("/candidates/bulk", post(bulk_review_candidates))
        .route("/candidates/{id}", axum::routing::patch(patch_candidate))
        .route("/candidates/{id}/accept", post(accept_candidate))
        .route("/candidates/{id}/reject", post(reject_candidate))
        .route("/candidates/{id}/suppress", post(suppress_candidate))
        .route(
            "/assets/{id}",
            axum::routing::patch(patch_asset).delete(delete_asset),
        )
        .route(
            "/data-objects/{id}",
            axum::routing::patch(patch_data_object).delete(delete_data_object),
        )
        .route("/risks/{id}", delete(delete_risk))
        .route("/risks/{id}/override", post(override_risk))
        .route("/risks/{id}/rescore", post(rescore_risk))
        .route("/risks/{id}/treat", post(treat_risk))
        .route(
            "/risks/{id}/status",
            axum::routing::patch(patch_risk_status),
        )
        .route("/risks/{id}/treatments", get(list_risk_treatments))
        .route(
            "/controls/{id}/verifications",
            get(list_control_verifications),
        )
        .route("/controls/{id}", delete(delete_control))
        .route("/controls/{id}/verify", post(verify_control))
        .route("/controls/{id}", axum::routing::patch(patch_control))
        .route(
            "/controls/{id}/threats",
            get(list_control_threats).post(link_control_threat),
        )
        .route("/analysis-runs/{id}/results", get(list_run_results))
        .route("/analysis-runs/{id}", get(get_run))
        .route("/analysis-runs/{id}/events", get(analysis_events))
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/events", get(job_events))
        .route("/reports/{id}", get(get_report))
        .route("/reports/{id}/pdf", get(get_report_pdf));

    let attack_catalog = Router::new()
        .route(
            "/attack-catalog",
            get(get_attack_catalog).post(put_attack_catalog),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(RequestBodyLimitLayer::new(64 * 1024 * 1024));

    let sarif_import = Router::new()
        .route(
            "/threat-models/{id}/findings/import",
            post(import_sarif_findings),
        )
        .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(RequestBodyLimitLayer::new(8 * 1024 * 1024));

    api = api
        .route("/threat-models/{id}/attack-coverage", get(attack_coverage))
        .route(
            "/threat-models/{id}/attack-navigator",
            get(attack_navigator),
        )
        .route("/threat-models/{id}/attack-paths", get(attack_paths))
        .route(
            "/threat-models/{id}/agent/sessions",
            get(list_agent_sessions).post(create_agent_session),
        )
        .route(
            "/threat-models/{id}/agent/sessions/{session_id}/messages",
            get(list_agent_messages).post(agent_message),
        )
        .route(
            "/threat-models/{id}/collab/presence",
            get(list_presence).post(presence_heartbeat),
        )
        .route("/threat-models/{id}/collab/events", get(collab_events))
        .route(
            "/integrations/connectors",
            get(list_connectors).post(create_connector),
        )
        .route(
            "/integrations/connectors/{id}/dry-run/finding/{finding_id}",
            post(dry_run_finding),
        )
        .route(
            "/integrations/connectors/{id}/dry-run/remediation/{remediation_id}",
            post(dry_run_remediation),
        )
        .route(
            "/integrations/connectors/{id}/issues/finding/{finding_id}",
            post(create_finding_issue).put(update_finding_issue),
        )
        .route(
            "/integrations/connectors/{id}/issues/remediation/{remediation_id}",
            post(create_remediation_issue).put(update_remediation_issue),
        )
        .route("/integrations/webhooks/{kind}", post(integration_webhook))
        .route(
            "/threat-models/{id}/findings/export",
            get(export_findings_sarif),
        )
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .merge(attack_catalog)
        .merge(sarif_import);

    let mut app = Router::new()
        .nest("/api/v1", api)
        .fallback(crate::embed::static_handler)
        .layer(TraceLayer::new_for_http())
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            ),
        ));

    if state.config.dev {
        // Credentials cannot be combined with wildcard methods/headers.
        let cors = CorsLayer::new()
            .allow_origin(AllowOrigin::exact(HeaderValue::from_static(
                "http://localhost:5173",
            )))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                header::COOKIE,
            ])
            .allow_credentials(true);
        app = app.layer(cors);
    }

    app.with_state(state)
}

struct Auth(pub TenantCtx);
struct Token(pub String);

impl FromRequestParts<AppState> for Auth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_token(&parts.headers).ok_or(AppError::Unauthorized)?;
        let ctx = application::ctx_from_token(&state.pool, &token).await?;
        Ok(Auth(ctx))
    }
}

impl FromRequestParts<AppState> for Token {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Token(extract_token(&parts.headers).unwrap_or_default()))
    }
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = value.strip_prefix("Bearer ") {
            return Some(token.to_string());
        }
    }
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn session_cookie(token: &str, dev: bool) -> HeaderValue {
    let mut cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        12 * 3600
    );
    if !dev {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static("tf_session="))
}

#[utoipa::path(get, path = "/api/v1/health")]
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "product": "threat-forge"
    }))
}

#[utoipa::path(get, path = "/api/v1/openapi.json")]
async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

#[utoipa::path(get, path = "/api/v1/setup/status")]
async fn setup_status(State(state): State<AppState>) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::json!({
        "complete": application::setup_complete(&state.pool).await?
    })))
}

#[utoipa::path(post, path = "/api/v1/setup")]
async fn setup(
    State(state): State<AppState>,
    Json(body): Json<SetupRequest>,
) -> AppResult<Response> {
    let resp = application::setup(&state, body).await?;
    let mut response = Json(&resp).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&resp.token, state.config.dev),
    );
    Ok(response)
}

#[utoipa::path(post, path = "/api/v1/auth/login")]
async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> AppResult<Response> {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let outcome = application::login(&state, body, ip).await?;
    let mut response = Json(serde_json::json!(outcome)).into_response();
    // Only an outright session may set the cookie; a pending second factor must not.
    if let application::LoginOutcome::Session(session) = &outcome {
        response.headers_mut().insert(
            header::SET_COOKIE,
            session_cookie(&session.token, state.config.dev),
        );
    }
    Ok(response)
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/verify")]
async fn verify_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MfaVerify>,
) -> AppResult<Response> {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let session = application::verify_mfa_challenge(&state, body, ip).await?;
    let mut response = Json(serde_json::json!(session)).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&session.token, state.config.dev),
    );
    Ok(response)
}

#[utoipa::path(get, path = "/api/v1/auth/mfa")]
async fn mfa_status(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::mfa_status(&state, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/enroll")]
async fn mfa_enroll(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::mfa_enroll(&state, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/confirm")]
async fn mfa_confirm(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<MfaCode>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::mfa_confirm(&state, &ctx, &body.code).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/disable")]
async fn mfa_disable(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<MfaDisable>,
) -> AppResult<StatusCode> {
    application::mfa_disable(&state, &ctx, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/logout")]
async fn logout(State(state): State<AppState>, Token(token): Token) -> AppResult<StatusCode> {
    if !token.is_empty() {
        application::logout(&state.pool, &token).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/logout-all")]
async fn logout_all(State(state): State<AppState>, Auth(ctx): Auth) -> AppResult<StatusCode> {
    application::logout_all(&state.pool, &ctx).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/change-password")]
async fn change_password(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Token(token): Token,
    Json(body): Json<ChangePassword>,
) -> AppResult<StatusCode> {
    application::change_password(&state.pool, &ctx, body, &token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/password-reset/request")]
async fn password_reset_request(
    State(state): State<AppState>,
    Json(body): Json<PasswordResetRequest>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::request_password_reset(&state, body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/auth/password-reset/confirm")]
async fn password_reset_confirm(
    State(state): State<AppState>,
    Json(body): Json<PasswordResetConfirm>,
) -> AppResult<StatusCode> {
    application::confirm_password_reset(&state.pool, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/auth/email-verification/request")]
async fn email_verification_request(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::request_email_verification(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/auth/email-verification/confirm")]
async fn email_verification_confirm(
    State(state): State<AppState>,
    Json(body): Json<EmailVerifyConfirm>,
) -> AppResult<StatusCode> {
    application::confirm_email_verification(&state.pool, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/auth/me")]
async fn me(State(state): State<AppState>, Auth(ctx): Auth) -> AppResult<Json<AuthUser>> {
    Ok(Json(
        application::load_auth_user(&state.pool, &ctx.user_id).await?,
    ))
}

#[utoipa::path(get, path = "/api/v1/projects")]
async fn list_projects(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_projects(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/projects")]
async fn create_project(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<CreateProject>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_project(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/projects/{id}")]
async fn get_project(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_project(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/projects/{id}")]
async fn patch_project(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchProject>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_project(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/projects/{id}")]
async fn delete_project(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_project(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/threat-models")]
async fn list_models(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_models(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/threat-models")]
async fn create_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateModel>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_model(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}")]
async fn get_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_model(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/threat-models/{id}")]
async fn patch_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchModel>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_model(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/threat-models/{id}")]
async fn delete_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_model(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/lock")]
async fn lock_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::set_lock(&state.pool, &ctx, &id, true).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/unlock")]
async fn unlock_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::set_lock(&state.pool, &ctx, &id, false).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/architecture")]
async fn get_architecture(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_architecture(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(put, path = "/api/v1/threat-models/{id}/architecture")]
async fn put_architecture(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ArchitectureWrite>,
) -> AppResult<Json<serde_json::Value>> {
    let architecture = application::put_architecture(&state.pool, &ctx, &id, body, false).await?;
    application::maybe_policy_analysis(&state, &ctx, &id, "save").await?;
    Ok(Json(serde_json::to_value(architecture)?))
}

#[utoipa::path(put, path = "/api/v1/threat-models/{id}/analysis-policy")]
async fn put_analysis_policy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<crate::domain::AnalysisPolicy>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::put_analysis_policy(&state, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/validate")]
async fn validate_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::json!({
        "issues": application::validate(&state.pool, &ctx, &id).await?
    })))
}

#[derive(Deserialize)]
struct AnalyzeQuery {
    wait: Option<bool>,
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/analyze")]
async fn analyze_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(q): Query<AnalyzeQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::enqueue_analysis(&state, &ctx, &id, q.wait.unwrap_or(true)).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/analysis-runs")]
async fn list_runs(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_analysis_runs(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/candidates")]
async fn list_candidates(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_candidates(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/threats")]
async fn list_threats(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_threats(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/threats")]
async fn create_threat(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateThreat>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::create_threat(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/threats/{id}")]
async fn patch_threat(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchThreat>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_threat(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/threats/{id}")]
async fn delete_threat(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_threat(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/scenarios")]
async fn list_scenarios(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_scenarios_for_model(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/scenarios")]
async fn create_scenario(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateScenario>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_scenario(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/rule-exceptions")]
async fn list_rule_exceptions(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_rule_exceptions(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/rule-exceptions")]
async fn create_rule_exception(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateRuleException>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_rule_exception(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(patch, path = "/api/v1/rule-exceptions/{id}")]
async fn update_rule_exception(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchRuleException>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::update_rule_exception(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/rule-exceptions/{id}")]
async fn delete_rule_exception(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_rule_exception(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(patch, path = "/api/v1/scenarios/{id}")]
async fn patch_scenario(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchScenario>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_scenario(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/scenarios/{id}")]
async fn delete_scenario(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_scenario(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/treatment-coverage")]
async fn treatment_coverage(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::treatment_coverage(&state.pool, &ctx, &id).await?,
    )?))
}

/// `may this release ship?` with no query uses the platform defaults; the query lets a caller
/// ask a stricter or laxer question without a request body on a GET.
#[derive(Deserialize, utoipa::IntoParams)]
struct ReleaseGateQuery {
    fail_on_level: Option<String>,
    fail_on_risk_score: Option<i64>,
    fail_on_finding_severity: Option<String>,
    require_controls_verified: Option<bool>,
    fail_on_expired_acceptance: Option<bool>,
}

#[utoipa::path(
    get,
    path = "/api/v1/threat-models/{id}/release-gate",
    params(ReleaseGateQuery)
)]
async fn release_gate(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(q): Query<ReleaseGateQuery>,
) -> AppResult<Json<serde_json::Value>> {
    // No query parameter means "ask the model's own question": the stored policy is used, which is
    // what the publish transition uses too. One parameter means the caller is overriding that
    // question, and the override starts from what the model stores rather than from the platform
    // defaults, so overriding one field cannot silently reset the others.
    let overridden = q.fail_on_level.is_some()
        || q.fail_on_risk_score.is_some()
        || q.fail_on_finding_severity.is_some()
        || q.require_controls_verified.is_some()
        || q.fail_on_expired_acceptance.is_some();
    let policy = if overridden {
        let mut policy = application::model_gate_policy(&state.pool, &ctx, &id).await?;
        if let Some(level) = q.fail_on_level {
            policy.fail_on_level = level;
        }
        if let Some(score) = q.fail_on_risk_score {
            policy.fail_on_risk_score = Some(score);
        }
        if let Some(severity) = q.fail_on_finding_severity {
            policy.fail_on_finding_severity = severity;
        }
        if let Some(required) = q.require_controls_verified {
            policy.require_controls_verified = required;
        }
        if let Some(expires) = q.fail_on_expired_acceptance {
            policy.fail_on_expired_acceptance = expires;
        }
        Some(policy)
    } else {
        None
    };
    Ok(Json(serde_json::to_value(
        application::release_gate(&state.pool, &ctx, &id, policy).await?,
    )?))
}

/// The model's own release policy, so the bar a release is judged by is editable rather than
/// something a caller has to remember to pass.
#[utoipa::path(get, path = "/api/v1/threat-models/{id}/gate-policy")]
async fn get_gate_policy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_gate_policy(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(put, path = "/api/v1/threat-models/{id}/gate-policy")]
async fn put_gate_policy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PutGatePolicy>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::put_gate_policy(&state.pool, &ctx, &id, body.policy.as_ref()).await?,
    )?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
struct PutGatePolicy {
    /// The policy to store. `null` clears it, putting the platform defaults back in force.
    #[serde(default)]
    policy: Option<crate::engines::gate::GatePolicy>,
}

/// Why the model may need modelling again: architecture changes since the last analysis.
#[utoipa::path(get, path = "/api/v1/threat-models/{id}/remodel-signals")]
async fn remodel_signals(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::remodel_signals(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/security-requirements")]
async fn list_security_requirements(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_security_requirements(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/security-requirements")]
async fn create_security_requirement(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::CreateSecurityRequirement>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_security_requirement(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(patch, path = "/api/v1/security-requirements/{id}")]
async fn patch_security_requirement(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::PatchSecurityRequirement>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_security_requirement(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/security-requirements/{id}")]
async fn delete_security_requirement(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_security_requirement(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/security-requirements/{id}/verify")]
async fn verify_security_requirement(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::VerifySecurityRequirement>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::verify_security_requirement(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/requirements-coverage")]
async fn requirement_coverage(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::requirement_coverage(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/risks")]
async fn list_risks(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_risks(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/risks")]
async fn create_risk(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateRisk>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_risk(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

/// What the active model makes of a breakdown, for a form that wants to show the score before it
/// saves. A GET is not used because the breakdown is a JSON body and can be long.
#[utoipa::path(post, path = "/api/v1/threat-models/{id}/risk-score-preview")]
async fn preview_risk_score(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PreviewRiskScore>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::preview_risk_score(&state.pool, &ctx, &id, &body.breakdown).await?,
    )?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
struct PreviewRiskScore {
    breakdown: crate::engines::risk::RiskBreakdown,
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/controls")]
async fn list_controls(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_controls(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/controls")]
async fn create_control(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateControl>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_control(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/findings")]
async fn list_findings(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_findings(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/findings/import")]
async fn import_sarif_findings(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ImportSarif>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::import_sarif_findings(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/findings/export")]
async fn export_findings_sarif(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let doc = application::export_findings_sarif(&state.pool, &ctx, &id).await?;
    let body = serde_json::to_vec_pretty(&doc)?;
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/sarif+json"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"findings.sarif\""),
    );
    Ok(response)
}

#[utoipa::path(patch, path = "/api/v1/findings/{id}")]
async fn patch_finding(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchFinding>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_finding(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/findings/{id}")]
async fn delete_finding(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_finding(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct CandidateInboxQuery {
    assignee: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/candidates")]
async fn list_candidates_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<CandidateInboxQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_candidates_inbox(&state.pool, &ctx, query.assignee.as_deref())
            .await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/controls")]
async fn list_controls_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_controls_inbox(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/risks")]
async fn list_risks_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_risks_inbox(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/findings")]
async fn list_findings_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_findings_inbox(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/remediation")]
async fn list_remediation_inbox(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_remediation_inbox(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/references")]
async fn list_references(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_references(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/references")]
async fn create_reference(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateReference>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_reference(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(delete, path = "/api/v1/references/{id}")]
async fn delete_reference(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_reference(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/evidence")]
async fn list_evidence(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_evidence(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/evidence")]
async fn create_evidence(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateEvidence>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_evidence(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/evidence/upload")]
async fn upload_evidence(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    mut multipart: Multipart,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    let mut title = String::new();
    let mut related_type = None;
    let mut related_id = None;
    let mut filename = String::new();
    let mut content_type = None;
    let mut bytes: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "title" => {
                title = field
                    .text()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
            }
            "related_type" => {
                related_type = Some(
                    field
                        .text()
                        .await
                        .map_err(|e| AppError::BadRequest(e.to_string()))?,
                );
            }
            "related_id" => {
                related_id = Some(
                    field
                        .text()
                        .await
                        .map_err(|e| AppError::BadRequest(e.to_string()))?,
                );
            }
            "file" => {
                filename = field.file_name().unwrap_or("upload.bin").to_string();
                content_type = field.content_type().map(|v| v.to_string());
                bytes = Some(
                    field
                        .bytes()
                        .await
                        .map_err(|e| AppError::BadRequest(e.to_string()))?
                        .to_vec(),
                );
            }
            _ => {
                let _ = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
            }
        }
    }
    let Some(bytes) = bytes else {
        return Err(AppError::Validation(
            "multipart file field is required".into(),
        ));
    };
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::upload_evidence_file(
                &state,
                &ctx,
                &id,
                UploadEvidenceMeta {
                    title,
                    related_type,
                    related_id,
                },
                &filename,
                content_type.as_deref(),
                &bytes,
            )
            .await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/evidence/{id}/content")]
async fn download_evidence_content(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let (filename, content_type, bytes) =
        application::evidence_file_bytes(&state, &ctx, &id).await?;
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    let disposition = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

#[utoipa::path(delete, path = "/api/v1/evidence/{id}")]
async fn delete_evidence(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_evidence(&state, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/assets")]
async fn list_assets(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_assets(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/assets")]
async fn create_asset(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateAsset>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_asset(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(patch, path = "/api/v1/assets/{id}")]
async fn patch_asset(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchAsset>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_asset(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/data-objects")]
async fn list_data_objects(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_data_objects(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/data-objects")]
async fn create_data_object(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateDataObject>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_data_object(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(patch, path = "/api/v1/data-objects/{id}")]
async fn patch_data_object(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchDataObject>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_data_object(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/assets/{id}")]
async fn delete_asset(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_asset(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/api/v1/data-objects/{id}")]
async fn delete_data_object(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_data_object(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/reports")]
async fn create_report(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateReport>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::generate_report(&state, &ctx, &id, &body).await?,
    )?))
}

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/export")]
async fn export_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(q): Query<ExportQuery>,
) -> AppResult<impl IntoResponse> {
    let format = q.format.unwrap_or_else(|| "json".into());
    let (body, ctype) = application::export_model(&state.pool, &ctx, &id, &format).await?;
    Ok(([(header::CONTENT_TYPE, ctype)], body))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/diagram")]
async fn get_diagram(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(q): Query<ExportQuery>,
) -> AppResult<Response> {
    let format = q.format.unwrap_or_else(|| "svg".into());
    let (filename, content_type, bytes) =
        application::export_diagram(&state.pool, &ctx, &id, &format).await?;
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    let disposition = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

#[derive(Deserialize)]
struct ImportBody {
    content: String,
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/import")]
async fn import_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ImportBody>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::create_import_draft(&state.pool, &ctx, &id, &body.content).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/import-draft")]
async fn get_import_draft(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    // `null` means the model has no staged import. That is an ordinary answer,
    // not a 404: the workspace asks on every load and a 404 would log an error
    // each time for a model that simply has nothing pending.
    Ok(Json(serde_json::to_value(
        application::get_import_draft(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/import-draft/commit")]
async fn commit_import_draft(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::commit_import_draft(&state, &ctx, &id).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/threat-models/{id}/import-draft")]
async fn discard_import_draft(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::discard_import_draft(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/candidates/{id}/accept")]
async fn accept_candidate(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ReviewAction>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::review_candidate(&state.pool, &ctx, &id, "accept", body).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/candidates/{id}")]
async fn patch_candidate(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<crate::application::PatchCandidate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_candidate(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/candidates/bulk")]
async fn bulk_review_candidates(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<crate::application::BulkReview>,
) -> AppResult<Json<serde_json::Value>> {
    let updated = application::review_candidates_bulk(&state.pool, &ctx, body).await?;
    Ok(Json(serde_json::json!({"updated": updated})))
}

#[utoipa::path(post, path = "/api/v1/candidates/{id}/reject")]
async fn reject_candidate(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ReviewAction>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::review_candidate(&state.pool, &ctx, &id, "reject", body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/candidates/{id}/suppress")]
async fn suppress_candidate(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ReviewAction>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::review_candidate(&state.pool, &ctx, &id, "suppress", body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/risks/{id}/override")]
async fn override_risk(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<RiskOverride>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::override_risk(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/risks/{id}")]
async fn delete_risk(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_risk(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Scores an existing risk again, which is how a risk moves onto another method after the
/// organization changes its default model.
#[utoipa::path(post, path = "/api/v1/risks/{id}/rescore")]
async fn rescore_risk(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<RescoreRisk>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::rescore_risk(
            &state.pool,
            &ctx,
            &id,
            body.risk_model_id.as_deref(),
            &body.breakdown,
            body.keep_override.unwrap_or(false),
        )
        .await?,
    )?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
struct RescoreRisk {
    breakdown: crate::engines::risk::RiskBreakdown,
    /// The model to score with. Omitted means the organization's active default.
    #[serde(default)]
    risk_model_id: Option<String>,
    /// Keep an override that was made with the risk's old method. Refused when the methods differ,
    /// because the two scales are not comparable.
    #[serde(default)]
    keep_override: Option<bool>,
}

#[utoipa::path(post, path = "/api/v1/risks/{id}/treat")]
async fn treat_risk(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<RiskTreat>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::treat_risk(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/risks/{id}/status")]
async fn patch_risk_status(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchRiskStatus>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_risk_status(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/risks/{id}/treatments")]
async fn list_risk_treatments(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_risk_treatments(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/controls/{id}/verifications")]
async fn list_control_verifications(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_control_verifications(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/controls/{id}/verify")]
async fn verify_control(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<VerifyControl>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::verify_control(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/controls/{id}")]
async fn delete_control(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_control(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(patch, path = "/api/v1/controls/{id}")]
async fn patch_control(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<PatchControl>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::patch_control(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/controls/{id}/threats")]
async fn list_control_threats(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_control_threats(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/controls/{id}/threats")]
async fn link_control_threat(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<LinkControlThreat>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::link_control_threat(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/analysis-runs/{id}/results")]
async fn list_run_results(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_analysis_results(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/analysis-runs/{id}")]
async fn get_run(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_analysis_run(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/jobs/{id}")]
async fn get_job(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let job = application::read_job(&state.pool, &ctx, &id).await?;
    Ok(Json(serde_json::to_value(job)?))
}

#[utoipa::path(get, path = "/api/v1/jobs/{id}/events")]
async fn job_events(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>> {
    let _ = application::read_job(&state.pool, &ctx, &id).await?;
    Ok(sse_for_job(&state, id))
}

#[utoipa::path(get, path = "/api/v1/analysis-runs/{id}/events")]
async fn analysis_events(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>> {
    let run = application::get_analysis_run(&state.pool, &ctx, &id).await?;
    let job_id = run
        .job_id
        .ok_or_else(|| AppError::NotFound("analysis job".into()))?;
    Ok(sse_for_job(&state, job_id))
}

fn sse_for_job(
    state: &AppState,
    job_id: String,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.jobs.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |event| {
        let Ok(event) = event else { return None };
        if event.job_id != job_id {
            return None;
        }
        Some(Ok(Event::default()
            .json_data(event)
            .unwrap_or_else(|_| Event::default().data("{}"))))
    });
    Sse::new(stream)
}

#[utoipa::path(get, path = "/api/v1/reports/{id}")]
async fn get_report(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::get_report(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/reports/{id}/pdf")]
async fn get_report_pdf(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let (filename, bytes) = application::render_report_pdf(&state.pool, &ctx, &id).await?;
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    let disposition = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

#[derive(Debug, Deserialize)]
struct AuditListQuery {
    action: Option<String>,
    resource_type: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/audit-events")]
async fn list_audit(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<AuditListQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_audit(
            &state.pool,
            &ctx,
            query.action.as_deref(),
            query.resource_type.as_deref(),
        )
        .await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/comments")]
async fn list_comments(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_comments(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/comments")]
async fn create_comment(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<CreateComment>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::create_comment(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(delete, path = "/api/v1/comments/{id}")]
async fn delete_comment(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::delete_comment(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/activity")]
async fn list_model_activity(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_model_activity(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/audit")]
async fn list_model_audit(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(query): Query<AuditListQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_model_audit(
            &state.pool,
            &ctx,
            &id,
            query.action.as_deref(),
            query.resource_type.as_deref(),
        )
        .await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/rule-packs")]
async fn list_rule_packs(
    State(state): State<AppState>,
    Auth(_ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::list_rule_packs(&state.pool).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/dashboard")]
async fn dashboard(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::dashboard(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/users")]
async fn list_users(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_users(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/users")]
async fn invite_user(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::InviteUser>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::invite_user(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/teams")]
async fn list_teams(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_teams(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/teams")]
async fn create_team(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateTeam>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_team(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(post, path = "/api/v1/teams/{id}/members")]
async fn add_team_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::AddTeamMember>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::add_team_member(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/teams/{id}/members")]
async fn list_team_members(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_team_members(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/teams/{id}/members/{user_id}")]
async fn remove_team_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, user_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    application::v1::remove_team_member(&state.pool, &ctx, &id, &user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/api-tokens")]
async fn list_tokens(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_tokens(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/api-tokens")]
async fn create_token(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateToken>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_token(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(delete, path = "/api/v1/api-tokens/{id}")]
async fn revoke_token(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::v1::revoke_token(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/libraries")]
async fn list_libraries(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<LibrariesQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_libraries(&state.pool, &ctx, query.project_id.as_deref()).await?,
    )?))
}

#[derive(Debug, Deserialize)]
struct LibrariesQuery {
    project_id: Option<String>,
}

#[utoipa::path(post, path = "/api/v1/libraries")]
async fn create_library_item(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateLibraryItem>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(application::v1::create_library_item(&state.pool, &ctx, body).await?),
    ))
}

#[utoipa::path(get, path = "/api/v1/control-catalog")]
async fn list_control_catalog(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_control_catalog(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/control-packs")]
async fn list_control_packs(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_control_packs(&state.pool, &ctx).await?,
    )?))
}

#[derive(Debug, Deserialize)]
struct TaxonomyQuery {
    scheme: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/taxonomy")]
async fn list_taxonomy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<TaxonomyQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_taxonomy(&state.pool, &ctx, query.scheme.as_deref()).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/attack-catalog")]
async fn get_attack_catalog(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::get_attack_catalog(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/attack-catalog")]
async fn put_attack_catalog(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::put_attack_catalog(&state.pool, &ctx, &body.to_string()).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/attack-coverage")]
async fn attack_coverage(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::attack_coverage(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/attack-navigator")]
async fn attack_navigator(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::attack_navigator(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/attack-paths")]
async fn attack_paths(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::attack_paths(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/agent/sessions")]
async fn create_agent_session(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v2::AgentSessionCreate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::create_agent_session(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/agent/sessions")]
async fn list_agent_sessions(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::list_agent_sessions(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/threat-models/{id}/agent/sessions/{session_id}/messages"
)]
async fn agent_message(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, session_id)): Path<(String, String)>,
    Json(body): Json<application::v2::AgentMessageRequest>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::agent_message(&state.pool, &ctx, &id, &session_id, body).await?,
    )?))
}

#[utoipa::path(
    get,
    path = "/api/v1/threat-models/{id}/agent/sessions/{session_id}/messages"
)]
async fn list_agent_messages(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, session_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::list_agent_messages(&state.pool, &ctx, &id, &session_id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/collab/presence")]
async fn presence_heartbeat(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v2::PresenceHeartbeat>,
) -> AppResult<Json<serde_json::Value>> {
    let _ = application::get_model(&state.pool, &ctx, &id).await?;
    Ok(Json(serde_json::to_value(
        application::v2::presence_heartbeat(&state, &ctx, &id, body),
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/collab/presence")]
async fn list_presence(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let _ = application::get_model(&state.pool, &ctx, &id).await?;
    Ok(Json(serde_json::to_value(
        application::v2::presence_roster(&state, &id),
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/collab/events")]
async fn collab_events(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>>> {
    let _ = application::get_model(&state.pool, &ctx, &id).await?;
    let rx = state.presence.subscribe();
    let model_id = id.clone();
    let stream = BroadcastStream::new(rx).filter_map(move |event| {
        let Ok(event) = event else { return None };
        if event.model_id != model_id {
            return None;
        }
        Some(Ok(Event::default()
            .json_data(event)
            .unwrap_or_else(|_| Event::default().data("{}"))))
    });
    Ok(Sse::new(stream))
}

#[utoipa::path(get, path = "/api/v1/integrations/connectors")]
async fn list_connectors(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::list_connectors(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/integrations/connectors")]
async fn create_connector(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v2::IntegrationConnectorCreate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::create_connector(&state.pool, &ctx, body).await?,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/integrations/connectors/{id}/dry-run/finding/{finding_id}"
)]
async fn dry_run_finding(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, finding_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::dry_run_finding_issue(&state.pool, &ctx, &id, &finding_id).await?,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/integrations/connectors/{id}/dry-run/remediation/{remediation_id}"
)]
async fn dry_run_remediation(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, remediation_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::dry_run_remediation_issue(&state.pool, &ctx, &id, &remediation_id).await?,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/integrations/connectors/{id}/issues/finding/{finding_id}"
)]
async fn create_finding_issue(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, finding_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::create_finding_issue(&state, &ctx, &id, &finding_id).await?,
    )?))
}

#[utoipa::path(
    post,
    path = "/api/v1/integrations/connectors/{id}/issues/remediation/{remediation_id}"
)]
async fn create_remediation_issue(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, remediation_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::create_remediation_issue(&state, &ctx, &id, &remediation_id).await?,
    )?))
}

#[utoipa::path(
    put,
    path = "/api/v1/integrations/connectors/{id}/issues/finding/{finding_id}"
)]
async fn update_finding_issue(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, finding_id)): Path<(String, String)>,
    Json(body): Json<application::v2::IntegrationIssueUpdate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::update_finding_issue(&state, &ctx, &id, &finding_id, body).await?,
    )?))
}

#[utoipa::path(
    put,
    path = "/api/v1/integrations/connectors/{id}/issues/remediation/{remediation_id}"
)]
async fn update_remediation_issue(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, remediation_id)): Path<(String, String)>,
    Json(body): Json<application::v2::IntegrationIssueUpdate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v2::update_remediation_issue(&state, &ctx, &id, &remediation_id, body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/integrations/webhooks/{kind}")]
async fn integration_webhook(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(kind): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> AppResult<Json<serde_json::Value>> {
    let connector_id = body.get("connector_id").and_then(|v| v.as_str());
    let headers = body
        .get("headers")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let payload = body.get("payload").cloned().unwrap_or(body.clone());
    Ok(Json(
        application::v2::record_webhook(&state.pool, &ctx, connector_id, &kind, headers, payload)
            .await?,
    ))
}

#[utoipa::path(post, path = "/api/v1/taxonomy")]
async fn create_taxonomy_item(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateTaxonomyItem>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_taxonomy_item(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[derive(Debug, Deserialize)]
struct RuleVersionsQuery {
    pack_id: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/rule-versions")]
async fn list_rule_versions(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<RuleVersionsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_rule_versions(&state.pool, &ctx, query.pack_id.as_deref()).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/rule-versions")]
async fn create_rule_version(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateRuleVersion>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_rule_version(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(post, path = "/api/v1/rule-versions/{id}/publish")]
async fn publish_rule_version(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::publish_rule_version(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/rules/simulate")]
async fn simulate_rule(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::SimulateRule>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(
        application::v1::simulate_rule(&state.pool, &ctx, body).await?,
    ))
}

#[utoipa::path(patch, path = "/api/v1/organization")]
async fn rename_organization(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::RenameOrganization>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::rename_organization(&state.pool, &ctx, body).await?,
    )?))
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    q: String,
}

#[utoipa::path(get, path = "/api/v1/search")]
async fn search(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Query(query): Query<SearchQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::search(&state.pool, &ctx, &query.q).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/templates")]
async fn list_templates(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_templates(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/report-templates")]
async fn list_report_templates(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_report_templates(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(put, path = "/api/v1/report-templates/{kind}/{format}")]
async fn upsert_report_template(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((kind, format)): Path<(String, String)>,
    Json(body): Json<application::v1::UpsertReportTemplate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::upsert_report_template(&state.pool, &ctx, &kind, &format, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/report-templates/{kind}/{format}")]
async fn delete_report_template(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((kind, format)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    application::v1::delete_report_template(&state.pool, &ctx, &kind, &format).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/retention-policy")]
async fn get_retention_policy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::get_retention_policy(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(put, path = "/api/v1/retention-policy")]
async fn update_retention_policy(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::UpsertRetentionPolicy>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::update_retention_policy(&state.pool, &ctx, body).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/retention-policy/purge")]
async fn purge_retention(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::purge_retention(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/plugins")]
async fn list_plugins(
    State(state): State<AppState>,
    Auth(_ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(application::v1::list_plugins(
        &state.config.data_dir.join("plugins"),
    ))?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/revisions")]
async fn list_revisions(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_revisions(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/snapshots")]
async fn list_snapshots(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_snapshots(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/snapshots")]
async fn create_snapshot(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::CreateSnapshot>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_snapshot(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[derive(Deserialize)]
struct DiffQuery {
    from: String,
    to: String,
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/diff")]
async fn diff_revisions(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Query(q): Query<DiffQuery>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::diff_revisions(&state.pool, &ctx, &id, &q.from, &q.to).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/transition")]
async fn transition_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::TransitionModel>,
) -> AppResult<Json<serde_json::Value>> {
    let model = application::v1::transition_model(&state.pool, &ctx, &id, body).await?;
    if model.status == "published" {
        application::maybe_policy_analysis(&state, &ctx, &id, "publish").await?;
    }
    Ok(Json(serde_json::to_value(model)?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/remediation")]
async fn list_remediation(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_remediation(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/remediation")]
async fn create_remediation(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::CreateRemediation>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_remediation(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(patch, path = "/api/v1/remediation/{id}")]
async fn patch_remediation(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::PatchRemediation>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::patch_remediation(&state.pool, &ctx, &id, body).await?,
    )?))
}

#[utoipa::path(delete, path = "/api/v1/remediation/{id}")]
async fn delete_remediation(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::v1::delete_remediation(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ApplyTemplate {
    template_id: String,
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/apply-template")]
async fn apply_template(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<ApplyTemplate>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::apply_template(&state.pool, &ctx, &id, &body.template_id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/snapshots/{id}/restore")]
async fn restore_snapshot(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::restore_snapshot(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/reports")]
async fn list_reports(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_reports(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/roles")]
async fn list_roles(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_roles(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/roles")]
async fn create_role(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateRole>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_role(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(get, path = "/api/v1/permissions")]
async fn list_permissions(Auth(ctx): Auth) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_permissions(&ctx)?,
    )?))
}

#[utoipa::path(get, path = "/api/v1/risk-models")]
async fn list_risk_models(
    State(state): State<AppState>,
    Auth(ctx): Auth,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_risk_models(&state.pool, &ctx).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/risk-models")]
async fn create_risk_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Json(body): Json<application::v1::CreateRiskModel>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::create_risk_model(&state.pool, &ctx, body).await?,
        )?),
    ))
}

#[utoipa::path(post, path = "/api/v1/risk-models/{id}/default")]
async fn set_default_risk_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::set_default_risk_model(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(patch, path = "/api/v1/risk-models/{id}")]
async fn rename_risk_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<RenameRiskModel>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::rename_risk_model(&state.pool, &ctx, &id, &body.name).await?,
    )?))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
struct RenameRiskModel {
    name: String,
}

#[utoipa::path(delete, path = "/api/v1/risk-models/{id}")]
async fn delete_risk_model(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    application::v1::delete_risk_model(&state.pool, &ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/members")]
async fn list_project_members(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_project_members(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/members")]
async fn add_project_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::AddProjectMember>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::add_project_member(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(delete, path = "/api/v1/projects/{id}/members/{user_id}")]
async fn remove_project_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, user_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    application::v1::remove_project_member(&state.pool, &ctx, &id, &user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/threat-models/{id}/members")]
async fn list_model_members(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::to_value(
        application::v1::list_model_members(&state.pool, &ctx, &id).await?,
    )?))
}

#[utoipa::path(post, path = "/api/v1/threat-models/{id}/members")]
async fn add_model_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
    Json(body): Json<application::v1::AddModelMember>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(
            application::v1::add_model_member(&state.pool, &ctx, &id, body).await?,
        )?),
    ))
}

#[utoipa::path(delete, path = "/api/v1/threat-models/{id}/members/{user_id}")]
async fn remove_model_member(
    State(state): State<AppState>,
    Auth(ctx): Auth,
    Path((id, user_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    application::v1::remove_model_member(&state.pool, &ctx, &id, &user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
