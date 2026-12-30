//! Threat Forge 2.0.0 feature smoke tests.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use threat_forge::api;
use threat_forge::config::AppConfig;
use threat_forge::db;
use threat_forge::state::AppState;
use tower::ServiceExt;

async fn boot() -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("v2.db")).await.unwrap();
    let state = AppState::new(
        pool,
        AppConfig {
            bind: "127.0.0.1:0".into(),
            data_dir: dir.path().to_path_buf(),
            database_url: String::new(),
            db_max_connections: 8,
            dev: true,
            session_ttl_hours: 12,
            mfa_encryption_key: None,
        },
    );
    // Analysis wait=true needs the job worker, same as the v1/mvp harness.
    threat_forge::application::spawn_workers(state.clone());
    (api::router(state), dir)
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn setup_and_login(app: &axum::Router) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/setup")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "organization_name": "V2 Org",
                "email": "owner@example.com",
                "password": "password-password-1",
                "display_name": "Owner"
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK, "{:?}", res.status());

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "email": "owner@example.com",
                "password": "password-password-1"
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn health_reports_version_2() {
    let (app, _dir) = boot().await;
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], "2.0.45");
}

#[tokio::test]
async fn attack_paths_and_agent_and_presence() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;

    // project + model
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/projects")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"name": "P"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "create project {}",
        res.status()
    );
    let project_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/projects/{project_id}/threat-models"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"name": "M"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "create model {}",
        res.status()
    );
    let model_id = json_body(res).await["id"].as_str().unwrap().to_string();

    // Import example architecture via put architecture-ish: use import draft from example yaml
    let yaml = include_str!("../examples/example-threat-model.yaml");
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/import"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"content": yaml}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "import draft");
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/threat-models/{model_id}/import-draft/commit"
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "commit draft");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/attack-paths"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "paths");
    let paths = json_body(res).await;
    assert!(!paths["paths"].as_array().unwrap().is_empty());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/agent/sessions"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"title": "t"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let session_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/threat-models/{model_id}/agent/sessions/{session_id}/messages"
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"content": "validate and show attack paths"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let messages = json_body(res).await;
    assert_eq!(messages.as_array().unwrap().len(), 2);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/collab/presence"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"action": "view", "selection": "api"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/collab/presence"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!json_body(res).await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn openapi_code_assist_import_draft_format() {
    let parsed = threat_forge::engines::import::parse_import(
        r#"{"openapi":"3.0.3","info":{"title":"X","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#,
    )
    .unwrap();
    assert_eq!(parsed.1, "openapi");
    assert!(parsed.0.elements.iter().any(|e| e.id == "api"));
}

#[test]
fn webhook_header_redaction_strips_secrets_before_storage() {
    use threat_forge::application::v2::redact_webhook_headers;
    let raw = json!({
        "Authorization": "Bearer leak-me",
        "Cookie": "tf_session=abc",
        "Set-Cookie": "x=1",
        "X-Api-Key": "key-123",
        "X-Request-Id": "keep-me",
        "Content-Type": "application/json"
    });
    let safe = redact_webhook_headers(&raw);
    assert_eq!(safe["Authorization"], "[redacted]");
    assert_eq!(safe["Cookie"], "[redacted]");
    assert_eq!(safe["Set-Cookie"], "[redacted]");
    assert_eq!(safe["X-Api-Key"], "[redacted]");
    assert_eq!(safe["X-Request-Id"], "keep-me");
    assert_eq!(safe["Content-Type"], "application/json");
    let encoded = safe.to_string();
    assert!(!encoded.contains("leak-me"));
    assert!(!encoded.contains("key-123"));
}

#[tokio::test]
async fn webhook_intake_accepts_redacted_storage_path() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/webhooks/jira")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "headers": {
                            "Authorization": "Bearer leak-me",
                            "X-Request-Id": "keep-me"
                        },
                        "payload": { "ok": true }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["status"], "received");
    assert!(body["id"].as_str().unwrap().len() > 8);
}

#[tokio::test]
async fn security_engineer_lifecycle_connects_end_to_end() {
    // Organization → Project → Threat Model → Architecture → Validate → Analyze
    // → Review → Threat/Scenario/Risk → Treatment → Control verify → Report,
    // plus risks inbox and attack paths in the technical report.
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/projects")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name": "Lifecycle", "description": "e2e"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "project {}",
        res.status()
    );
    let project_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/projects/{project_id}/threat-models"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name": "Lifecycle model", "profile": "web-api", "environment": "production"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "model {}",
        res.status()
    );
    let model_id = json_body(res).await["id"].as_str().unwrap().to_string();

    // Apply a known template so architecture + analysis have something to work with.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/apply-template"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"template_id": "tmpl-rest-api"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "apply-template");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/validate"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "validate");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/threat-models/{model_id}/analyze?wait=true"
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from("{}".to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let analyze_status = res.status();
    let analyze_body = json_body(res).await;
    assert_eq!(
        analyze_status,
        StatusCode::OK,
        "analyze {analyze_status} {analyze_body}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/candidates"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "list candidates");
    let candidates = json_body(res).await;
    let candidate = candidates
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["status"] == "candidate")
                .cloned()
        })
        .expect("at least one pending candidate after analyze");
    let candidate_id = candidate["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/candidates/{candidate_id}/accept"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "accept candidate {}",
        res.status()
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/risks"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "list risks");
    let risks = json_body(res).await;
    let risk = risks
        .as_array()
        .and_then(|rows| rows.first())
        .expect("accept materializes a risk");
    let risk_id = risk["id"]
        .as_str()
        .or_else(|| risk["risk"]["id"].as_str())
        .expect("risk id")
        .to_string();

    // Risks inbox must surface the open risk for the Findings Center queue.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/risks")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "risks inbox");
    let inbox = json_body(res).await;
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == risk_id),
        "open risk missing from inbox: {inbox}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/risks/{risk_id}/treat"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"strategy": "mitigate", "notes": "Add control and verify"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::OK, "treat risk");

    // Mitigate leaves the risk in the Findings Center queue until controls are verified.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/risks")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "risks inbox after treat");
    let inbox_after_treat = json_body(res).await;
    assert!(
        inbox_after_treat
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == risk_id && row["status"] == "treatment_planned"),
        "treatment_planned risk must stay in inbox: {inbox_after_treat}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/controls"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "list controls");
    let controls = json_body(res).await;
    let control = controls
        .as_array()
        .and_then(|rows| rows.first())
        .expect("accept materializes a control");
    let control_id = control["id"].as_str().expect("control id").to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/evidence"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "kind": "note",
                        "title": "Auth middleware deployed",
                        "body": "Verified JWT required on /api",
                        "related_type": "control",
                        "related_id": control_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "evidence for control {}",
        res.status()
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/controls/{control_id}/verify"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"result": "pass", "notes": "Verified in staging"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "verify control");
    let verified = json_body(res).await;
    assert_eq!(verified["status"], "verified", "{verified}");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/risks"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let risks_after = json_body(res).await;
    let risk_after = risks_after
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == risk_id || row["risk"]["id"] == risk_id)
        .expect("risk still listed");
    let status = risk_after
        .get("status")
        .or_else(|| risk_after.pointer("/risk/status"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert_eq!(
        status, "mitigated",
        "verified mitigate controls must close the risk: {risk_after}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/risks")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let inbox_after_verify = json_body(res).await;
    assert!(
        inbox_after_verify
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != risk_id),
        "mitigated risk must leave inbox: {inbox_after_verify}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/findings"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let findings = json_body(res).await;
    assert!(
        findings
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["source"] == "accepted_candidate")
            .all(|row| row["status"] == "resolved"),
        "accepted-candidate findings resolve with mitigated risk: {findings}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/release-gate"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "release-gate");
    let gate = json_body(res).await;
    assert!(
        gate["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["subject_id"] != risk_id),
        "mitigated risk must not block release: {gate}"
    );

    // Attack paths are reachable and feed the technical report.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/attack-paths"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "attack-paths");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/reports"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"kind": "technical", "format": "markdown"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "report {}",
        res.status()
    );
    let report = json_body(res).await;
    let body = report["body"].as_str().unwrap_or("");
    assert!(
        body.contains("Attack paths") || body.contains("attack path"),
        "technical report must include attack paths section: {body}"
    );
    assert!(
        body.contains("Risks") || body.contains("risk"),
        "report risks: {body}"
    );
}

async fn call(
    app: &axum::Router,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let res = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

/// Project → model → REST API template → validate → analyze → accept the first candidate.
/// Returns (model_id, risk_id, threat_id, linked control ids).
async fn model_with_accepted_risk(
    app: &axum::Router,
    token: &str,
    project_id: &str,
    name: &str,
) -> (String, String, String, Vec<String>) {
    let (status, model) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": name, "profile": "web-api", "environment": "production"})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "model {status} {model}"
    );
    let model_id = model["id"].as_str().unwrap().to_string();
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/apply-template"),
        Some(json!({"template_id": "tmpl-rest-api"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "apply-template {body}");
    let (status, _) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/validate"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "validate");
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "analyze {body}");
    let (_, candidates) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/candidates"),
        None,
    )
    .await;
    let candidate_id = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["status"] == "candidate")
        .expect("pending candidate")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/candidates/{candidate_id}/accept"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "accept {body}");
    let (_, risks) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        None,
    )
    .await;
    let risk = &risks.as_array().unwrap()[0];
    let risk_id = risk["id"].as_str().unwrap().to_string();
    let threat_id = risk["threat_id"].as_str().unwrap().to_string();
    let controls = linked_control_ids(app, token, &model_id, &threat_id).await;
    assert!(!controls.is_empty(), "accept materializes a linked control");
    (model_id, risk_id, threat_id, controls)
}

async fn linked_control_ids(
    app: &axum::Router,
    token: &str,
    model_id: &str,
    threat_id: &str,
) -> Vec<String> {
    let (_, controls) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        None,
    )
    .await;
    controls
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["threat_id"] == threat_id)
        .map(|row| row["id"].as_str().unwrap().to_string())
        .collect()
}

async fn risk_state(app: &axum::Router, token: &str, model_id: &str, risk_id: &str) -> String {
    let (_, risks) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        None,
    )
    .await;
    risks
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == risk_id)
        .expect("risk listed")["status"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn risk_in_inbox(app: &axum::Router, token: &str, risk_id: &str) -> bool {
    let (_, inbox) = call(app, token, "GET", "/api/v1/risks", None).await;
    inbox
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == risk_id)
}

async fn gate_blocks_risk(app: &axum::Router, token: &str, model_id: &str, risk_id: &str) -> bool {
    let (status, gate) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/release-gate"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "release-gate {gate}");
    gate["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["subject_id"] == risk_id)
}

async fn finding_in_inbox(app: &axum::Router, token: &str, model_id: &str) -> bool {
    let (_, inbox) = call(app, token, "GET", "/api/v1/findings", None).await;
    inbox.as_array().unwrap().iter().any(|row| {
        row["model_id"] == model_id
            && row["source"] == "accepted_candidate"
            && matches!(row["status"].as_str(), Some("open") | Some("in_progress"))
    })
}

async fn gate_blocks_finding_for_model(app: &axum::Router, token: &str, model_id: &str) -> bool {
    let (status, gate) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/release-gate"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "release-gate {gate}");
    gate["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["code"] == "open_high_finding")
}

async fn accepted_finding_id(app: &axum::Router, token: &str, model_id: &str) -> String {
    let (_, findings) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/findings"),
        None,
    )
    .await;
    findings
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["source"] == "accepted_candidate")
        .expect("accepted_candidate finding")["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn open_remediation_id(app: &axum::Router, token: &str, finding_id: &str) -> String {
    let (_, inbox) = call(app, token, "GET", "/api/v1/remediation", None).await;
    inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == finding_id)
        .expect("remediation for finding")["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn accepted_findings_resolved(app: &axum::Router, token: &str, model_id: &str) -> bool {
    let (_, findings) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/findings"),
        None,
    )
    .await;
    findings
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["source"] == "accepted_candidate")
        .all(|row| row["status"] == "resolved")
}

async fn verify_pass(app: &axum::Router, token: &str, model_id: &str, control_id: &str) {
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/evidence"),
        Some(json!({
            "kind": "note",
            "title": "Evidence",
            "body": "Checked in staging",
            "related_type": "control",
            "related_id": control_id,
        })),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "evidence {status} {body}"
    );
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/controls/{control_id}/verify"),
        Some(json!({"result": "pass", "notes": "Verified in staging"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify {body}");
    assert_eq!(body["status"], "verified", "{body}");
}

async fn treat(app: &axum::Router, token: &str, risk_id: &str, strategy: &str) -> String {
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/risks/{risk_id}/treat"),
        Some(json!({"strategy": strategy, "notes": "regression"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "treat {body}");
    body["status"].as_str().unwrap().to_string()
}

async fn new_project(app: &axum::Router, token: &str) -> String {
    let (_, project) = call(
        app,
        token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Regression", "description": "2.0.14"})),
    )
    .await;
    project["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn mitigate_closes_risk_when_controls_were_verified_first() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "verify then mitigate").await;

    for control in &controls {
        verify_pass(&app, &token, &model_id, control).await;
    }
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "open",
        "verification before any treatment leaves the risk open"
    );

    let status = treat(&app, &token, &risk_id, "mitigate").await;
    assert_eq!(
        status, "mitigated",
        "mitigate after every linked control passed must close the risk"
    );
    assert!(!risk_in_inbox(&app, &token, &risk_id).await);
    assert!(accepted_findings_resolved(&app, &token, &model_id).await);
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);
}

#[tokio::test]
async fn not_applicable_controls_settle_mitigate_risks() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;

    // Mitigate first, then mark the only control not applicable.
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "mitigate then n/a").await;
    assert_eq!(
        treat(&app, &token, &risk_id, "mitigate").await,
        "treatment_planned"
    );
    for control in &controls {
        let (status, body) = call(
            &app,
            &token,
            "PATCH",
            &format!("/api/v1/controls/{control}"),
            Some(json!({"status": "not_applicable"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "patch {body}");
    }
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated"
    );
    assert!(!risk_in_inbox(&app, &token, &risk_id).await);
    assert!(accepted_findings_resolved(&app, &token, &model_id).await);
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);

    // Not applicable first, then mitigate.
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "n/a then mitigate").await;
    for control in &controls {
        let (status, _) = call(
            &app,
            &token,
            "PATCH",
            &format!("/api/v1/controls/{control}"),
            Some(json!({"status": "not_applicable"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(treat(&app, &token, &risk_id, "mitigate").await, "mitigated");
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);

    // One control verified, a second one not applicable.
    let (model_id, risk_id, threat_id, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "mixed").await;
    let (_, model_controls) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        None,
    )
    .await;
    let control = model_controls
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == controls[0].as_str())
        .unwrap()
        .clone();
    let (status, second) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        Some(json!({"control_id": control["control_id"], "threat_id": threat_id})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "second control {second}");
    let second_id = second["id"].as_str().unwrap().to_string();
    treat(&app, &token, &risk_id, "mitigate").await;
    verify_pass(&app, &token, &model_id, &controls[0]).await;
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned",
        "an unsettled second control keeps the risk planned"
    );
    let (status, _) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/controls/{second_id}"),
        Some(json!({"status": "not_applicable"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated"
    );
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);

    // A failed verification is not settled.
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "failed").await;
    treat(&app, &token, &risk_id, "mitigate").await;
    for control in &controls {
        let (status, body) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/controls/{control}/verify"),
            Some(json!({"result": "fail", "notes": "Not in place"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "fail {body}");
    }
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned"
    );
    assert!(gate_blocks_risk(&app, &token, &model_id, &risk_id).await);
}

#[tokio::test]
async fn deleting_or_linking_controls_reevaluates_mitigate_risks() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;

    // Delete the unsettled control; the remaining verified control settles the risk.
    let (model_id, risk_id, threat_id, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "delete unsettled").await;
    let (_, model_controls) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        None,
    )
    .await;
    let control = model_controls
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == controls[0].as_str())
        .unwrap()
        .clone();
    let (_, second) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        Some(json!({"control_id": control["control_id"], "threat_id": threat_id})),
    )
    .await;
    let second_id = second["id"].as_str().unwrap().to_string();
    treat(&app, &token, &risk_id, "mitigate").await;
    verify_pass(&app, &token, &model_id, &controls[0]).await;
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned"
    );
    let (status, _) = call(
        &app,
        &token,
        "DELETE",
        &format!("/api/v1/controls/{second_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated"
    );
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);

    // Deleting the only control leaves an unbacked mitigation open.
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "delete only").await;
    treat(&app, &token, &risk_id, "mitigate").await;
    for control in &controls {
        call(
            &app,
            &token,
            "DELETE",
            &format!("/api/v1/controls/{control}"),
            None,
        )
        .await;
    }
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned"
    );

    // A control verified before it is linked settles the risk once linked.
    let (model_id, risk_id, threat_id, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "link verified").await;
    treat(&app, &token, &risk_id, "mitigate").await;
    let (_, model_controls) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        None,
    )
    .await;
    let control = model_controls
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == controls[0].as_str())
        .unwrap()
        .clone();
    for control in &controls {
        call(
            &app,
            &token,
            "DELETE",
            &format!("/api/v1/controls/{control}"),
            None,
        )
        .await;
    }
    let (status, unlinked) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        Some(json!({"control_id": control["control_id"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unlinked}");
    let unlinked_id = unlinked["id"].as_str().unwrap().to_string();
    verify_pass(&app, &token, &model_id, &unlinked_id).await;
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned"
    );
    let (status, body) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/controls/{unlinked_id}/threats"),
        Some(json!({"threat_id": threat_id})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "link {body}");
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated"
    );
    assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);
}

#[tokio::test]
async fn avoid_and_transfer_stay_planned_until_closed_manually() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    for strategy in ["avoid", "transfer"] {
        let (model_id, risk_id, _threat, controls) =
            model_with_accepted_risk(&app, &token, &project_id, strategy).await;
        for control in &controls {
            verify_pass(&app, &token, &model_id, control).await;
        }
        assert_eq!(
            treat(&app, &token, &risk_id, strategy).await,
            "treatment_planned",
            "{strategy} is a decision closed by a person, not by control verification"
        );
        assert!(risk_in_inbox(&app, &token, &risk_id).await);
        let (status, body) = call(
            &app,
            &token,
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "mitigated", "notes": "done"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!risk_in_inbox(&app, &token, &risk_id).await);
        assert!(!gate_blocks_risk(&app, &token, &model_id, &risk_id).await);
    }
}

#[tokio::test]
async fn failed_verification_reopens_mitigated_risk() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "fail after mitigate").await;
    for control in &controls {
        verify_pass(&app, &token, &model_id, control).await;
    }
    assert_eq!(treat(&app, &token, &risk_id, "mitigate").await, "mitigated");
    assert!(!risk_in_inbox(&app, &token, &risk_id).await);

    let control_id = &controls[0];
    let (status, body) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/controls/{control_id}/verify"),
        Some(json!({"result": "fail", "notes": "Regressed in staging"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fail verify {body}");
    assert_eq!(body["status"], "failed", "{body}");
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned",
        "failed verification must reopen the mitigated risk"
    );
    assert!(risk_in_inbox(&app, &token, &risk_id).await);
    assert!(gate_blocks_risk(&app, &token, &model_id, &risk_id).await);
    assert!(
        !accepted_findings_resolved(&app, &token, &model_id).await,
        "auto-resolved findings reopen with the risk"
    );
}

#[tokio::test]
async fn unsettled_control_change_reopens_mitigated_risk() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, threat_id, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "patch reopen").await;
    for control in &controls {
        verify_pass(&app, &token, &model_id, control).await;
    }
    assert_eq!(treat(&app, &token, &risk_id, "mitigate").await, "mitigated");

    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/controls/{}", controls[0]),
        Some(json!({"status": "implemented", "notes": "rolled back"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned",
        "unsettling a settled control must reopen the risk"
    );

    // A brand-new unsettled control after mitigation also reopens.
    for control in &controls {
        verify_pass(&app, &token, &model_id, control).await;
    }
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated"
    );
    let (_, model_controls) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        None,
    )
    .await;
    let catalog_id = model_controls
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == controls[0].as_str())
        .unwrap()["control_id"]
        .clone();
    let (status, created) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/controls"),
        Some(json!({
            "control_id": catalog_id,
            "threat_id": threat_id,
            "notes": "extra control after mitigate"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "treatment_planned",
        "adding an unsettled control after mitigation must reopen"
    );
}

#[tokio::test]
async fn patch_treatment_planned_closes_when_controls_already_settled() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "status planned").await;
    for control in &controls {
        verify_pass(&app, &token, &model_id, control).await;
    }
    // Record mitigate via treat first so the latest strategy is mitigate, then reopen manually
    // and park as treatment_planned again through the status PATCH path.
    assert_eq!(treat(&app, &token, &risk_id, "mitigate").await, "mitigated");
    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/risks/{risk_id}/status"),
        Some(json!({"status": "open", "notes": "reopen for rework"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/risks/{risk_id}/status"),
        Some(json!({"status": "treatment_planned", "notes": "back to mitigate"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Latest strategy before this PATCH was whatever treat/status left; after setting
    // treatment_planned the copy-forward strategy should still be mitigate and controls
    // are settled, so reevaluation closes it.
    assert_eq!(
        risk_state(&app, &token, &model_id, &risk_id).await,
        "mitigated",
        "treatment_planned with settled mitigate controls must auto-close: {body}"
    );
}

fn architecture_ids(architecture: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    for key in ["elements", "flows", "boundaries"] {
        for row in architecture[key].as_array().into_iter().flatten() {
            ids.push(row["id"].as_str().unwrap().to_string());
        }
    }
    ids.sort();
    ids
}

#[tokio::test]
async fn template_and_export_import_work_on_a_second_model() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;

    let mut models = Vec::new();
    for name in ["first", "second"] {
        let (_, model) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": name})),
        )
        .await;
        models.push(model["id"].as_str().unwrap().to_string());
    }
    let mut applied = Vec::new();
    for model_id in &models {
        let (status, body) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/threat-models/{model_id}/apply-template"),
            Some(json!({"template_id": "tmpl-rest-api"})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "apply-template on {model_id}: {body}"
        );
        applied.push(architecture_ids(&body));
    }
    assert!(applied[0].contains(&"api".to_string()), "{:?}", applied[0]);
    assert_eq!(applied[0].len(), applied[1].len());
    assert!(
        applied[1].iter().all(|id| !applied[0].contains(id)),
        "second model gets its own architecture ids: {applied:?}"
    );
    let (_, flows) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{}/architecture", models[1]),
        None,
    )
    .await;
    let element_ids: Vec<String> = flows["elements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_string())
        .collect();
    for flow in flows["flows"].as_array().unwrap() {
        assert!(element_ids.contains(&flow["source_id"].as_str().unwrap().to_string()));
        assert!(element_ids.contains(&flow["target_id"].as_str().unwrap().to_string()));
    }

    // Re-applying on the second model keeps its ids.
    let (status, again) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{}/apply-template", models[1]),
        Some(json!({"template_id": "tmpl-rest-api"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(architecture_ids(&again), applied[1]);

    // Analyze the first model, then import its export into a third model.
    let (status, _) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{}/analyze?wait=true", models[0]),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/threat-models/{}/export?format=yaml",
                    models[0]
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let export = String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let (_, third) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "third"})),
    )
    .await;
    let third_id = third["id"].as_str().unwrap().to_string();
    let mut imported = Vec::new();
    for _ in 0..2 {
        let (status, draft) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/threat-models/{third_id}/import"),
            Some(json!({"content": export})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "draft {draft}");
        let (status, body) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/threat-models/{third_id}/import-draft/commit"),
            Some(json!({})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "commit export into another model: {body}"
        );
        imported.push(architecture_ids(&body));
    }
    assert_eq!(imported[0], imported[1], "re-import keeps the remapped ids");
    let (_, architecture) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{third_id}/architecture"),
        None,
    )
    .await;
    let ids = architecture_ids(&architecture);
    let (_, candidates) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{third_id}/candidates"),
        None,
    )
    .await;
    let mut refs = 0;
    for candidate in candidates.as_array().unwrap() {
        let affected: Vec<String> = serde_json::from_str(
            candidate["affected_element_ids_json"]
                .as_str()
                .unwrap_or("[]"),
        )
        .unwrap();
        for id in affected {
            refs += 1;
            assert!(
                ids.contains(&id),
                "imported candidate points at missing element {id}: {ids:?}"
            );
        }
    }
    assert!(refs > 0, "exported candidates carry affected elements");
}

#[tokio::test]
async fn unfinished_findings_and_remediation_stay_in_inbox_and_work_counts() {
    // Marking work in_progress used to drop it from Findings Center / dashboard counts while the
    // release gate still treated it as open. Unfinished = open + in_progress.
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/projects")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name": "Unfinished Project", "description": null}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "project {}",
        res.status()
    );
    let project_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/projects/{project_id}/threat-models"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name": "Unfinished Model", "profile": "web-api", "environment": "production"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(res.status(), StatusCode::OK | StatusCode::CREATED),
        "model {}",
        res.status()
    );
    let model_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/threat-models/{model_id}/apply-template"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"template_id": "tmpl-rest-api"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "apply-template");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/threat-models/{model_id}/analyze?wait=true"
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from("{}".to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let analyze_status = res.status();
    let analyze_body = json_body(res).await;
    assert_eq!(
        analyze_status,
        StatusCode::OK,
        "analyze {analyze_status} {analyze_body}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/threat-models/{model_id}/candidates"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "list candidates");
    let candidates = json_body(res).await;
    let candidate_id = candidates
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["status"] == "candidate")
                .and_then(|row| row["id"].as_str())
                .map(str::to_string)
        })
        .expect("pending candidate");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/candidates/{candidate_id}/accept"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "accept candidate");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/findings")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "findings inbox");
    let findings = json_body(res).await;
    let finding_id = findings
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["model_id"] == model_id)
                .and_then(|row| row["id"].as_str())
                .map(str::to_string)
        })
        .expect("finding from accept");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/remediation")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "remediation inbox");
    let rem = json_body(res).await;
    let task_id = rem
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["finding_id"] == finding_id)
                .and_then(|row| row["id"].as_str())
                .map(str::to_string)
        })
        .expect("remediation from accept");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/findings/{finding_id}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"status": "in_progress"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "patch finding");
    assert_eq!(json_body(res).await["status"], "in_progress");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/remediation/{task_id}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"status": "in_progress"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "patch remediation");
    assert_eq!(json_body(res).await["status"], "in_progress");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/remediation")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "remediation inbox after progress"
    );
    let rem_inbox = json_body(res).await;
    assert!(
        rem_inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == task_id && row["status"] == "in_progress"),
        "in_progress remediation must stay in inbox: {rem_inbox}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/dashboard")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "dashboard");
    let dash = json_body(res).await;
    assert!(
        dash["open_findings"].as_i64().unwrap() >= 1,
        "in_progress finding must count as open work: {dash}"
    );
    assert!(
        dash["open_remediation"].as_i64().unwrap() >= 1,
        "in_progress remediation must count as open work: {dash}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/findings")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "findings after progress");
    let findings_after = json_body(res).await;
    let finding_after = findings_after
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == finding_id)
        .expect("finding still listed");
    assert!(
        finding_after["open_remediation"].as_i64().unwrap() >= 1,
        "finding open_remediation must count in_progress tasks: {finding_after}"
    );

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/remediation/{task_id}"))
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"status": "done"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "mark remediation done");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/remediation")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "remediation inbox after done");
    let rem_after_done = json_body(res).await;
    assert!(
        rem_after_done
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != task_id),
        "done remediation must leave inbox: {rem_after_done}"
    );
}

#[tokio::test]
async fn accepting_or_rejecting_risk_resolves_twin_findings() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;

    for strategy in ["accept", "reject"] {
        let (model_id, risk_id, _threat, _controls) =
            model_with_accepted_risk(&app, &token, &project_id, strategy).await;
        assert!(
            !accepted_findings_resolved(&app, &token, &model_id).await,
            "{strategy}: twin findings start open"
        );
        assert!(
            finding_in_inbox(&app, &token, &model_id).await,
            "{strategy}: twin finding is unfinished inbox work before the decision"
        );

        let expected = if strategy == "accept" {
            "accepted"
        } else {
            "rejected"
        };
        assert_eq!(
            treat(&app, &token, &risk_id, strategy).await,
            expected,
            "{strategy} must close the risk decision"
        );
        assert!(!risk_in_inbox(&app, &token, &risk_id).await);
        assert!(
            accepted_findings_resolved(&app, &token, &model_id).await,
            "{strategy} must resolve accepted-candidate twin findings"
        );
        assert!(
            !finding_in_inbox(&app, &token, &model_id).await,
            "{strategy}: resolved twins leave the findings inbox"
        );
        assert!(
            !gate_blocks_finding_for_model(&app, &token, &model_id).await,
            "{strategy}: release gate must not stay blocked on twin findings"
        );
    }
}

#[tokio::test]
async fn false_positive_status_resolves_in_progress_twin_remediation() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, _threat, _controls) =
        model_with_accepted_risk(&app, &token, &project_id, "false positive twin").await;

    let finding_id = accepted_finding_id(&app, &token, &model_id).await;
    let task_id = open_remediation_id(&app, &token, &finding_id).await;

    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/remediation/{task_id}"),
        Some(json!({"status": "in_progress"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "mark remediation in_progress {body}"
    );

    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/findings/{finding_id}"),
        Some(json!({"status": "in_progress"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "mark finding in_progress {body}");

    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/risks/{risk_id}/status"),
        Some(json!({"status": "false_positive", "notes": "duplicate of adjacent model"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "false_positive {body}");
    assert_eq!(body["status"], "false_positive");
    assert!(!risk_in_inbox(&app, &token, &risk_id).await);
    assert!(
        accepted_findings_resolved(&app, &token, &model_id).await,
        "false_positive must resolve the twin finding"
    );

    let (_, rem) = call(&app, &token, "GET", "/api/v1/remediation", None).await;
    assert!(
        rem.as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != task_id),
        "in_progress remediation must be marked done with the closed risk: {rem}"
    );
}

#[tokio::test]
async fn reopening_closed_risk_brings_twin_findings_back() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let project_id = new_project(&app, &token).await;
    let (model_id, risk_id, _threat, _controls) =
        model_with_accepted_risk(&app, &token, &project_id, "reopen after reject").await;

    assert_eq!(treat(&app, &token, &risk_id, "reject").await, "rejected");
    assert!(accepted_findings_resolved(&app, &token, &model_id).await);

    let (status, body) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/risks/{risk_id}/status"),
        Some(json!({"status": "open", "notes": "rejection withdrawn"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reopen {body}");
    assert_eq!(body["status"], "open");
    assert!(risk_in_inbox(&app, &token, &risk_id).await);
    assert!(
        !accepted_findings_resolved(&app, &token, &model_id).await,
        "leaving a closed status must reopen auto-resolved twins"
    );
    assert!(finding_in_inbox(&app, &token, &model_id).await);
}

/// `threat-forge analyze` on a model file proposes the candidates a stored Analyze run would
/// record. A stored run skips a rule that has an active rule exception on the model, and an
/// exported file carries those exceptions, so the file analysis must skip the same rules. An
/// expired exception no longer skips its rule.
#[test]
fn file_analyze_skips_rules_with_an_active_rule_exception() {
    let dir = tempfile::tempdir().unwrap();
    let example = std::fs::read_to_string("examples/example-threat-model.yaml").unwrap();
    let write = |name: &str, exceptions: &str| {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!("{example}security:\n  rule_exceptions:\n{exceptions}"),
        )
        .unwrap();
        path
    };
    let run = |path: &std::path::Path| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_threat-forge"))
            .arg("analyze")
            .arg("--model")
            .arg(path)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };

    let active = write(
        "active.yaml",
        "    - id: ex-active\n      rule_id: api.missing-authentication\n      reason: gateway authenticates\n    - id: ex-expired\n      rule_id: cloud.unencrypted-data-store\n      reason: earlier window\n      expires_at: \"2020-01-01\"\n",
    );
    let (code, out) = run(&active);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        !out.contains("[api.missing-authentication]"),
        "an active rule exception must skip its rule: {out}"
    );
    assert!(
        out.contains("[cloud.unencrypted-data-store]"),
        "an expired rule exception no longer skips its rule: {out}"
    );
    assert!(
        out.contains("[stride.spoofing-unauthenticated-entry]"),
        "{out}"
    );

    let all = write(
        "all.yaml",
        "    - id: ex-1\n      rule_id: api.missing-authentication\n      reason: r\n    - id: ex-2\n      rule_id: stride.spoofing-unauthenticated-entry\n      reason: r\n    - id: ex-3\n      rule_id: stride.repudiation-missing-audit\n      reason: r\n    - id: ex-4\n      rule_id: stride.dos-missing-rate-limit\n      reason: r\n    - id: ex-5\n      rule_id: cloud.unencrypted-data-store\n      reason: r\n      expires_at: \"2099-01-01T00:00:00+08:00\"\n",
    );
    let (code, out) = run(&all);
    assert_eq!(
        code,
        Some(0),
        "every hit is excepted, so analyze passes: {out}"
    );
    assert!(out.trim().is_empty(), "{out}");
}

/// `threat-forge analyze` on a model file runs the rule packs of the modeling kit the file
/// carries, the same packs a stored Analyze run selects from the model's profile. A file
/// without a kit, or with a null kit name, runs the full builtin pack.
#[test]
fn file_analyze_runs_the_rule_packs_of_the_files_modeling_profile() {
    let dir = tempfile::tempdir().unwrap();
    let example = std::fs::read_to_string("examples/example-threat-model.yaml").unwrap();
    let write = |name: &str, profile: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("{example}{profile}")).unwrap();
        path
    };
    let run = |path: &std::path::Path| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_threat-forge"))
            .arg("analyze")
            .arg("--model")
            .arg(path)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };

    let sdl = write("sdl.yaml", "profile:\n  name: sdl\n");
    let (code, out) = run(&sdl);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("[stride.spoofing-unauthenticated-entry]"),
        "{out}"
    );
    assert!(
        !out.contains("[api.missing-authentication]"),
        "the sdl kit does not run the api pack: {out}"
    );
    assert!(
        !out.contains("[cloud.unencrypted-data-store]"),
        "the sdl kit does not run the cloud pack: {out}"
    );

    let web = write("web.yaml", "profile:\n  name: web-api\n");
    let (code, out) = run(&web);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("[api.missing-authentication]"), "{out}");
    assert!(
        !out.contains("[cloud.unencrypted-data-store]"),
        "the web-api kit does not run the cloud pack: {out}"
    );

    let cloud = write("cloud.yaml", "profile:\n  name: cloud\n");
    let (_, cloud_out) = run(&cloud);
    let alias = write("cloud-native.yaml", "profile:\n  name: cloud-native\n");
    let (code, out) = run(&alias);
    assert_eq!(code, Some(1), "{out}");
    assert_eq!(
        out, cloud_out,
        "cloud-native is stored as cloud, so file analysis must use the cloud packs"
    );
    assert!(
        out.contains("[cloud.unencrypted-data-store]"),
        "cloud-native must run the cloud pack: {out}"
    );

    let micro = write("microservice.yaml", "profile:\n  name: microservice\n");
    let (_, micro_out) = run(&micro);
    let services = write("services.yaml", "profile:\n  name: services\n");
    let (code, out) = run(&services);
    assert_eq!(code, Some(1), "{out}");
    assert_eq!(
        out, micro_out,
        "services is stored as microservice, so file analysis must use the microservice packs"
    );
    assert!(
        out.contains("[api.missing-authentication]"),
        "services must run the api pack: {out}"
    );

    for (name, profile) in [("none.yaml", ""), ("null.yaml", "profile:\n  name: null\n")] {
        let path = write(name, profile);
        let (code, out) = run(&path);
        assert_eq!(code, Some(1), "{out}");
        assert!(
            out.contains("[api.missing-authentication]"),
            "{name}: {out}"
        );
        assert!(
            out.contains("[cloud.unencrypted-data-store]"),
            "{name}: {out}"
        );
    }
}

/// `threat-forge gate` starts from the release policy the file carries. A flag that was not
/// passed must not reset part of that policy: a file whose policy requires verified controls
/// is blocked by an unverified control unless `--require-controls-verified=false` lifts it.
#[test]
fn file_gate_keeps_the_files_controls_verified_requirement_unless_the_flag_overrides_it() {
    let dir = tempfile::tempdir().unwrap();
    let model = |name: &str, policy: &str| {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!(
                "schema_version: \"1.0\"\nid: tm-cli-gate\nname: CLI gate\nelements: []\nflows: []\nboundaries: []\n{policy}security:\n  threats: []\n  scenarios: []\n  risks: []\n  controls:\n    - id: ci-1\n      control_id: AC-1\n      status: implemented\n"
            ),
        )
        .unwrap();
        path
    };
    let required = model(
        "required.yaml",
        "gate_policy:\n  fail_on_level: high\n  fail_on_finding_severity: high\n  require_controls_verified: true\n  fail_on_expired_acceptance: true\n",
    );
    let optional = model("optional.yaml", "");
    let run = |path: &std::path::Path, extra: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_threat-forge"))
            .arg("gate")
            .arg("--model")
            .arg(path)
            .args(extra)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    };

    let (code, out) = run(&required, &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("unverified_control ci-1"), "{out}");

    let (code, out) = run(&required, &["--require-controls-verified"]);
    assert_eq!(code, Some(1), "{out}");

    let (code, out) = run(&required, &["--require-controls-verified=false"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("release gate: allowed"), "{out}");

    let (code, out) = run(&optional, &[]);
    assert_eq!(code, Some(0), "{out}");

    let (code, out) = run(&optional, &["--require-controls-verified"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("unverified_control ci-1"), "{out}");
}

async fn text_response(app: &axum::Router, token: &str, uri: &str) -> String {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "{uri}");
    String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

fn controls_section(report: &str) -> &str {
    report
        .split("## Controls and Verification")
        .nth(1)
        .unwrap_or("")
        .split("\n## ")
        .next()
        .unwrap_or("")
}

async fn stored_technical_controls(app: &axum::Router, token: &str, model_id: &str) -> String {
    let (status, report) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/reports"),
        Some(json!({"kind": "technical", "format": "markdown"})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "report {status} {report}"
    );
    controls_section(report["body"].as_str().unwrap_or("")).to_string()
}

async fn import_into(app: &axum::Router, token: &str, model_id: &str, content: &str) {
    let (status, draft) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/import"),
        Some(json!({"content": content})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "draft {draft}");
    let (status, body) = call(
        app,
        token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "commit {body}");
}

/// Import stamps every verification with one time unless the order is kept, and the stored
/// technical report reads verifications newest first. After an import, a control that failed
/// its first check and passed the retest must still show the retest, as it did before export.
#[tokio::test]
async fn imported_technical_report_shows_the_latest_control_verification() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let (_, project) = call(
        &app,
        &token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "P"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (model_id, _risk, _threat, controls) =
        model_with_accepted_risk(&app, &token, &project_id, "import verifications").await;
    let control = controls[0].clone();
    let (status, body) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/controls/{control}/verify"),
        Some(json!({"result": "fail", "notes": "first check failed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fail verify {body}");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    verify_pass(&app, &token, &model_id, &control).await;

    let before = stored_technical_controls(&app, &token, &model_id).await;
    assert!(
        before.contains("verification pass: Verified in staging"),
        "{before}"
    );
    let export = text_response(
        &app,
        &token,
        &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
    )
    .await;

    let (_, target) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "imported"})),
    )
    .await;
    let target_id = target["id"].as_str().unwrap().to_string();
    // Import once, then re-import the re-export, which is the round trip a team repeats.
    let mut content = export;
    for round in 0..2 {
        import_into(&app, &token, &target_id, &content).await;
        let after = stored_technical_controls(&app, &token, &target_id).await;
        assert!(
            after.contains("verification pass: Verified in staging"),
            "round {round}: imported stored report must show the latest verification: {after}"
        );
        assert!(
            !after.contains("first check failed"),
            "round {round}: imported stored report shows the earlier verification: {after}"
        );
        content = text_response(
            &app,
            &token,
            &format!("/api/v1/threat-models/{target_id}/export?format=yaml"),
        )
        .await;
        let file = threat_forge::application::file_report(&content, "technical").unwrap();
        let file = controls_section(&file);
        assert!(
            file.contains("verification pass: Verified in staging"),
            "round {round}: file report of the re-export: {file}"
        );

        let (_, listed) = call(
            &app,
            &token,
            "GET",
            &format!("/api/v1/threat-models/{target_id}/controls"),
            None,
        )
        .await;
        let mut history = Vec::new();
        for row in listed.as_array().unwrap() {
            let (_, rows) = call(
                &app,
                &token,
                "GET",
                &format!(
                    "/api/v1/controls/{}/verifications",
                    row["id"].as_str().unwrap()
                ),
                None,
            )
            .await;
            for item in rows.as_array().into_iter().flatten() {
                history.push(item["result"].as_str().unwrap_or("").to_string());
            }
        }
        assert_eq!(
            history,
            vec!["fail", "pass"],
            "round {round}: history order"
        );
    }
}

/// Import stamps every treatment with one time unless the order is kept, and the latest
/// treatment decides a risk's acceptance review date. A risk accepted until a date that has
/// passed and then accepted again without an end date is settled before export. After import,
/// the stored release gate, the Risks inbox, and the risk itself must still read the renewal as
/// the latest treatment, even when the treatment ids in the file do not sort in time order,
/// the way the file gate of the same export does.
#[tokio::test]
async fn imported_acceptance_review_date_comes_from_the_latest_treatment_in_file_order() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let (_, project) = call(
        &app,
        &token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "P"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (_, model) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "renewed acceptance"})),
    )
    .await;
    let model_id = model["id"].as_str().unwrap().to_string();
    let breakdown = json!({"method": "dread", "factors": [
        {"factor": "damage", "value": 8},
        {"factor": "reproducibility", "value": 8},
        {"factor": "exploitability", "value": 8},
        {"factor": "affected_users", "value": 8},
        {"factor": "discoverability", "value": 8},
    ]});
    let (status, risk) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        Some(json!({"title": "Renewed risk", "breakdown": breakdown})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "risk {status} {risk}"
    );
    let risk_id = risk["id"].as_str().unwrap().to_string();
    let (status, body) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/risks/{risk_id}/treat"),
        Some(json!({"strategy": "accept", "notes": "accepted for the pilot", "accept_expires_at": "2020-01-01"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "accept {body}");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (status, body) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/risks/{risk_id}/treat"),
        Some(json!({"strategy": "accept", "notes": "renewed without an end date"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "renew {body}");
    let (_, gate) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/release-gate"),
        None,
    )
    .await;
    assert!(
        !gate_codes(&gate).contains(&"expired_acceptance".to_string()),
        "renewed acceptance is settled before export: {gate}"
    );

    let export = text_response(
        &app,
        &token,
        &format!("/api/v1/threat-models/{model_id}/export?format=json"),
    )
    .await;
    let mut doc: Value = serde_json::from_str(&export).unwrap();
    let treatments = doc["security"]["treatments"].as_array_mut().unwrap();
    assert_eq!(treatments.len(), 2, "{export}");
    // Ids a person or another tool may have written: the earlier acceptance sorts after the
    // renewal, so an id tie break would pick the earlier one as latest.
    treatments[0]["id"] = json!("zz-first-acceptance");
    treatments[1]["id"] = json!("aa-renewal");
    let content = doc.to_string();
    let file_gate = threat_forge::application::file_gate(
        &content,
        &threat_forge::application::file_gate_policy(&content).unwrap(),
    )
    .unwrap();
    assert!(
        !file_gate
            .blockers
            .iter()
            .any(|blocker| blocker.code == "expired_acceptance"),
        "file gate reads the renewal as latest: {file_gate:?}"
    );

    let (_, target) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "imported renewal"})),
    )
    .await;
    let target_id = target["id"].as_str().unwrap().to_string();
    import_into(&app, &token, &target_id, &content).await;

    let (_, gate) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{target_id}/release-gate"),
        None,
    )
    .await;
    assert!(
        !gate_codes(&gate).contains(&"expired_acceptance".to_string()),
        "imported stored gate must read the renewal as the latest treatment: {gate}"
    );
    let (_, risks) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{target_id}/risks"),
        None,
    )
    .await;
    let imported = risks
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["title"] == "Renewed risk")
        .unwrap()
        .clone();
    assert_eq!(imported["status"], "accepted", "{imported}");
    assert!(
        imported["accept_expires_at"].is_null(),
        "imported risk must carry the renewal's review date: {imported}"
    );
    let (_, history) = call(
        &app,
        &token,
        "GET",
        &format!(
            "/api/v1/risks/{}/treatments",
            imported["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    let notes: Vec<&str> = history
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["notes"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        notes,
        vec!["accepted for the pilot", "renewed without an end date"],
        "treatment history keeps the file order"
    );
    let (_, inbox) = call(&app, &token, "GET", "/api/v1/risks", None).await;
    assert!(
        !inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["model_id"] == target_id.as_str()),
        "renewed acceptance must not return to the Risks inbox after import: {inbox}"
    );
}

fn gate_codes(gate: &Value) -> Vec<String> {
    gate["blockers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|blocker| blocker["code"].as_str().unwrap_or("").to_string())
        .collect()
}

/// The stored technical report cites the evidence each control's catalog entry asks for
/// (`required: ...`). The technical report rendered from the model's export by
/// `threat-forge report` must cite the same requirement on the same control line.
#[tokio::test]
async fn file_technical_report_cites_the_control_catalog_evidence_requirement() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let (_, project) = call(
        &app,
        &token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "P"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (model_id, _risk, _threat, _controls) =
        model_with_accepted_risk(&app, &token, &project_id, "catalog requirement").await;

    let stored = stored_technical_controls(&app, &token, &model_id).await;
    let required = "required: Record the login challenge (IdP config, screenshot, or policy) that proves the interface rejects unauthenticated callers.";
    assert!(
        stored.contains(required),
        "stored technical report cites the catalog requirement: {stored}"
    );

    let export = text_response(
        &app,
        &token,
        &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
    )
    .await;
    let file = threat_forge::application::file_report(&export, "technical").unwrap();
    let file = controls_section(&file);
    assert!(
        file.contains(required),
        "file technical report must cite the catalog requirement the stored report cites: {file}"
    );
    assert_eq!(
        file.trim(),
        stored.trim(),
        "file and stored technical reports list the same control lines"
    );
}

async fn login_as(app: &axum::Router, email: &str, password: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"email": email, "password": password}).to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    json_body(res).await["token"].as_str().unwrap().to_string()
}

async fn model_state(app: &axum::Router, token: &str, model_id: &str) -> Value {
    let (status, model) = call(
        app,
        token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    model
}

fn assert_unchanged(before: &Value, after: &Value, what: &str) {
    for field in ["status", "approved_by", "approved_at", "name"] {
        assert_eq!(before[field], after[field], "{what}: {field} changed");
    }
}

#[tokio::test]
async fn patch_model_cannot_change_lifecycle_status() {
    let (app, _dir) = boot().await;
    let owner = setup_and_login(&app).await;

    // A member holds model.write but not model.approve.
    let (status, invited) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/users",
        Some(json!({
            "email": "member@example.com",
            "password": "password-password-2",
            "display_name": "Member",
            "role": "member"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{invited}");
    let member = login_as(&app, "member@example.com", "password-password-2").await;

    let (_, project) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Lifecycle"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (status, model) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "Lifecycle model"})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "{model}"
    );
    let model_id = model["id"].as_str().unwrap().to_string();
    let patch_uri = format!("/api/v1/threat-models/{model_id}");
    let transition_uri = format!("/api/v1/threat-models/{model_id}/transition");

    let draft = model_state(&app, &owner, &model_id).await;
    assert_eq!(draft["status"], "draft", "{draft}");

    // The member can write the model, so a refusal below is about status, not access.
    let (status, renamed) = call(
        &app,
        &member,
        "PATCH",
        &patch_uri,
        Some(json!({"name": "Lifecycle model"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "member has model.write: {renamed}");

    for next in [
        "in_review",
        "approved",
        "published",
        "archived",
        "shipped-lol",
        "draft ",
        " draft",
        "",
    ] {
        for (who, token) in [("member", &member), ("owner", &owner)] {
            let (status, refused) = call(
                &app,
                token,
                "PATCH",
                &patch_uri,
                Some(json!({"name": "Sneaky rename", "status": next})),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{who} PATCH status {next:?} must be refused: {refused}"
            );
            assert!(
                refused.to_string().contains("/transition"),
                "the refusal points at the transition endpoint: {refused}"
            );
            let after = model_state(&app, &owner, &model_id).await;
            assert_unchanged(&draft, &after, &format!("{who} PATCH {next:?}"));
        }
    }

    // Echoing the current status, or omitting it, keeps metadata edits working.
    let (status, echoed) = call(
        &app,
        &member,
        "PATCH",
        &patch_uri,
        Some(json!({"name": "Renamed", "status": "draft"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{echoed}");
    assert_eq!(echoed["name"], "Renamed", "{echoed}");
    assert_eq!(echoed["status"], "draft", "{echoed}");
    let (status, plain) = call(
        &app,
        &owner,
        "PATCH",
        &patch_uri,
        Some(json!({"name": "Renamed again"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    assert_eq!(plain["name"], "Renamed again", "{plain}");
    assert_eq!(plain["status"], "draft", "{plain}");

    // Move to in_review through the transition endpoint, then try to approve by PATCH.
    let (status, submitted) = call(
        &app,
        &member,
        "POST",
        &transition_uri,
        Some(json!({"status": "in_review"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");
    let in_review = model_state(&app, &owner, &model_id).await;
    assert_eq!(in_review["status"], "in_review", "{in_review}");

    let (status, refused) = call(
        &app,
        &member,
        "POST",
        &transition_uri,
        Some(json!({"status": "approved"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "member cannot approve: {refused}"
    );

    for next in ["approved", "published", "draft", "shipped-lol"] {
        let (status, refused) = call(
            &app,
            &member,
            "PATCH",
            &patch_uri,
            Some(json!({"status": next})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "member PATCH in_review -> {next} must be refused: {refused}"
        );
        let after = model_state(&app, &owner, &model_id).await;
        assert_unchanged(
            &in_review,
            &after,
            &format!("member PATCH in_review -> {next}"),
        );
        assert!(after["approved_by"].is_null(), "{after}");
        assert!(after["approved_at"].is_null(), "{after}");
    }

    let (status, echoed) = call(
        &app,
        &member,
        "PATCH",
        &patch_uri,
        Some(json!({"description": "still in review", "status": "in_review"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{echoed}");
    assert_eq!(echoed["status"], "in_review", "{echoed}");

    // The owner approves through the transition endpoint; PATCH still cannot publish.
    let (status, approved) = call(
        &app,
        &owner,
        "POST",
        &transition_uri,
        Some(json!({"status": "approved"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "approved", "{approved}");
    assert!(approved["approved_by"].is_string(), "{approved}");

    for (who, token) in [("member", &member), ("owner", &owner)] {
        for next in ["published", "in_review", "archived"] {
            let (status, refused) = call(
                &app,
                token,
                "PATCH",
                &patch_uri,
                Some(json!({"status": next})),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{who} PATCH approved -> {next} must be refused: {refused}"
            );
            let after = model_state(&app, &owner, &model_id).await;
            assert_unchanged(
                &approved,
                &after,
                &format!("{who} PATCH approved -> {next}"),
            );
        }
    }

    let (status, echoed) = call(
        &app,
        &owner,
        "PATCH",
        &patch_uri,
        Some(json!({"status": "approved", "environment": "production"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{echoed}");
    assert_eq!(echoed["status"], "approved", "{echoed}");
    assert_eq!(echoed["approved_by"], approved["approved_by"], "{echoed}");
    assert_eq!(echoed["environment"], "production", "{echoed}");
}

#[tokio::test]
async fn import_and_restore_enforce_risk_override_and_valid_risk_statuses() {
    let (app, _dir) = boot().await;
    let owner = setup_and_login(&app).await;

    // A member holds model.write but not risk.override.
    let (status, invited) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/users",
        Some(json!({
            "email": "member-import-guard@example.com",
            "password": "password-password-2",
            "display_name": "Member Guard",
            "role": "member"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{invited}");
    let member = login_as(
        &app,
        "member-import-guard@example.com",
        "password-password-2",
    )
    .await;

    let (_, project) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Import Guard"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (status, model) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "Guard Model", "description": "initial"})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "{model}"
    );
    let model_id = model["id"].as_str().unwrap().to_string();

    // Put a minimal valid architecture.
    let (status, arch) = call(
        &app,
        &owner,
        "PUT",
        &format!("/api/v1/threat-models/{model_id}/architecture"),
        Some(json!({
            "elements": [
                {"id": "api", "type": "process", "name": "API"}
            ],
            "flows": [],
            "boundaries": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{arch}");

    // Create a high-severity DREAD risk (score 40) that blocks the release gate.
    let high_breakdown = json!({
        "method": "dread",
        "factors": [
            {"factor": "damage", "value": 8},
            {"factor": "reproducibility", "value": 8},
            {"factor": "exploitability", "value": 8},
            {"factor": "affected_users", "value": 8},
            {"factor": "discoverability", "value": 8}
        ]
    });
    let low_breakdown = json!({
        "method": "dread",
        "factors": [
            {"factor": "damage", "value": 1},
            {"factor": "reproducibility", "value": 1},
            {"factor": "exploitability", "value": 1},
            {"factor": "affected_users", "value": 1},
            {"factor": "discoverability", "value": 1}
        ]
    });
    let (status, risk1) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        Some(json!({"title": "High Risk 1", "breakdown": high_breakdown})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "{risk1}"
    );
    let risk1_id = risk1["id"].as_str().unwrap().to_string();

    let (_, gate_before) = call(
        &app,
        &owner,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/release-gate"),
        None,
    )
    .await;
    assert!(
        gate_codes(&gate_before).contains(&"open_high_risk".to_string()),
        "open high risk must block gate initially: {gate_before}"
    );

    let export_json = || {
        let app = app.clone();
        let owner = owner.clone();
        let model_id = model_id.clone();
        async move {
            let text = text_response(
                &app,
                &owner,
                &format!("/api/v1/threat-models/{model_id}/export?format=json"),
            )
            .await;
            serde_json::from_str::<Value>(&text).unwrap()
        }
    };

    let stage_and_commit = |token: String, doc: Value| {
        let app = app.clone();
        let model_id = model_id.clone();
        async move {
            let (st, draft) = call(
                &app,
                &token,
                "POST",
                &format!("/api/v1/threat-models/{model_id}/import"),
                Some(json!({"content": doc.to_string()})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "stage draft failed: {draft}");
            call(
                &app,
                &token,
                "POST",
                &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
                None,
            )
            .await
        }
    };

    // 1. Member cannot accept a risk via file import (lowercase or uppercase), and nothing is written.
    for attempted_status in ["accepted", "ACCEPTED"] {
        let mut doc = export_json().await;
        doc["name"] = json!("Tampered Name");
        doc["elements"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "sneaky", "type": "process", "name": "Sneaky"}));
        doc["security"]["risks"][0]["status"] = json!(attempted_status);
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "member accepting risk with {attempted_status} via import must be 403: {body}"
        );
        let (_, m) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
        )
        .await;
        assert_eq!(m["name"], "Guard Model", "model name must remain unchanged");
        let (_, a) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            None,
        )
        .await;
        assert_eq!(
            a["elements"].as_array().unwrap().len(),
            1,
            "architecture must remain unchanged on 403: {a}"
        );
        let (_, risks) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
        )
        .await;
        assert_eq!(risks[0]["status"], "open", "{risks}");
        let (_, gate) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
        )
        .await;
        assert!(
            gate_codes(&gate).contains(&"open_high_risk".to_string()),
            "gate must still block: {gate}"
        );
    }

    // 2. Member cannot add override_score, override_breakdown, or override_reason via import.
    {
        let mut doc = export_json().await;
        doc["security"]["risks"][0]["override_score"] = json!(5);
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "override_score only: {body}");
    }
    {
        let mut doc = export_json().await;
        doc["security"]["risks"][0]["override_breakdown"] = low_breakdown.clone();
        doc["security"]["risks"][0]["override_score"] = json!(5);
        doc["security"]["risks"][0]["override_reason"] = json!("member downgrade");
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "override_breakdown: {body}");
    }
    {
        let mut doc = export_json().await;
        doc["security"]["risks"][0]["override_reason"] = json!("reason only");
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "override_reason only: {body}");
    }
    {
        let (_, risks) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
        )
        .await;
        assert!(risks[0]["override_score"].is_null(), "{risks}");
        assert_eq!(risks[0]["final_score"], 40, "{risks}");
    }

    // 3. Unknown risk status is rejected with 400 before any writes (even for owner).
    for (who, tok) in [("member", &member), ("owner", &owner)] {
        let mut doc = export_json().await;
        doc["name"] = json!("Bad Status Name");
        doc["security"]["risks"][0]["status"] = json!("totally-fine");
        let (st, body) = call(
            &app,
            tok,
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({"content": doc.to_string()})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{who} importing unknown risk status must return 400: {body}"
        );
        let (_, risks) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
        )
        .await;
        assert_eq!(risks[0]["status"], "open", "{risks}");
    }

    // 4. Owner accepts risk1 with an expired review date and overrides a second risk.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/risks/{risk1_id}/treat"),
        Some(json!({
            "strategy": "accept",
            "notes": "temporary pilot acceptance",
            "accept_expires_at": "2020-01-01"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let (st, risk2) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        Some(json!({"title": "Overridden Risk 2", "breakdown": high_breakdown})),
    )
    .await;
    assert!(
        matches!(st, StatusCode::OK | StatusCode::CREATED),
        "{risk2}"
    );
    let risk2_id = risk2["id"].as_str().unwrap().to_string();
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/risks/{risk2_id}/override"),
        Some(json!({"breakdown": low_breakdown, "reason": "compensating control"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Member cannot extend, clear, add, or delete an accept treatment on an already-accepted risk.
    {
        let mut doc = export_json().await;
        doc["security"]["treatments"][0]["accept_expires_at"] = json!("2099-01-01");
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "extend accept_expires_at: {body}"
        );
    }
    {
        let mut doc = export_json().await;
        doc["security"]["treatments"][0]["accept_expires_at"] = Value::Null;
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "clear accept_expires_at: {body}");
    }
    {
        let mut doc = export_json().await;
        doc["security"]["treatments"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "tr-sneaky-renewal",
                "risk_id": risk1_id,
                "strategy": "accept",
                "status": "accepted",
                "notes": "member self-renewal"
            }));
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "add accept treatment: {body}");
    }
    {
        let mut doc = export_json().await;
        doc["security"]["treatments"] = json!([]);
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "delete accept treatment on accepted risk: {body}"
        );
    }
    // Member cannot alter or remove risk2's existing override.
    {
        let mut doc = export_json().await;
        let r2 = doc["security"]["risks"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["id"] == risk2_id)
            .unwrap();
        r2["override_reason"] = json!("altered reason");
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "alter override_reason: {body}");
    }
    {
        let mut doc = export_json().await;
        let r2 = doc["security"]["risks"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["id"] == risk2_id)
            .unwrap();
        r2["override_breakdown"] = Value::Null;
        r2["override_score"] = Value::Null;
        r2["override_reason"] = Value::Null;
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "remove existing override: {body}"
        );
    }
    let (_, gate_still_expired) = call(
        &app,
        &owner,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/release-gate"),
        None,
    )
    .await;
    assert!(
        gate_codes(&gate_still_expired).contains(&"expired_acceptance".to_string()),
        "expired_acceptance must still block: {gate_still_expired}"
    );

    // 5. Member CAN re-import unchanged acceptance + override while editing description & architecture.
    {
        let mut doc = export_json().await;
        doc["description"] = json!("member updated description");
        doc["elements"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "worker", "type": "process", "name": "Worker"}));
        let (st, body) = stage_and_commit(member.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "member re-importing unchanged acceptance & override must succeed: {body}"
        );
        let (_, m) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
        )
        .await;
        assert_eq!(m["description"], "member updated description");
        let (_, a) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            None,
        )
        .await;
        assert_eq!(a["elements"].as_array().unwrap().len(), 2, "{a}");
    }

    // 6. Owner (with risk.override) CAN import a new acceptance and override round-trip.
    {
        let mut doc = export_json().await;
        let r2 = doc["security"]["risks"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["id"] == risk2_id)
            .unwrap();
        r2["status"] = json!("accepted");
        doc["security"]["treatments"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "tr-owner-accept-r2",
                "risk_id": risk2_id,
                "strategy": "accept",
                "status": "accepted",
                "notes": "owner accepted via import",
                "accept_expires_at": "2099-12-31"
            }));
        let (st, body) = stage_and_commit(owner.clone(), doc).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "owner importing new acceptance must succeed: {body}"
        );
        let (_, risks) = call(
            &app,
            &owner,
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
        )
        .await;
        let r2 = risks
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == risk2_id)
            .unwrap();
        assert_eq!(r2["status"], "accepted", "{r2}");
    }

    // 7. Snapshot restore by a member that would re-introduce an acceptance is refused with 403.
    let (st, snap) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/snapshots"),
        Some(json!({"name": "accepted-state"})),
    )
    .await;
    assert!(matches!(st, StatusCode::OK | StatusCode::CREATED), "{snap}");
    let snap_id = snap["id"].as_str().unwrap().to_string();

    // Owner re-opens risk1 so current state no longer has risk1 accepted.
    let (st, body) = call(
        &app,
        &owner,
        "PATCH",
        &format!("/api/v1/risks/{risk1_id}/status"),
        Some(json!({"status": "open", "notes": "reopened for review"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Member restoring the snapshot would re-accept risk1 -> 403, risk1 stays open.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{snap_id}/restore"),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "member snapshot restore introducing acceptance must be 403: {body}"
    );
    let (_, risks) = call(
        &app,
        &owner,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        None,
    )
    .await;
    let r1 = risks
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == risk1_id)
        .unwrap();
    assert_eq!(
        r1["status"], "open",
        "risk1 must stay open after 403 restore: {r1}"
    );

    // Owner restoring the same snapshot succeeds -> 200, risk1 is accepted again.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/snapshots/{snap_id}/restore"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "owner restore must succeed: {body}");
    let (_, risks) = call(
        &app,
        &owner,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        None,
    )
    .await;
    let r1 = risks
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == risk1_id)
        .unwrap();
    assert_eq!(r1["status"], "accepted", "risk1 restored to accepted: {r1}");
}

#[tokio::test]
async fn snapshot_restore_enforces_model_approve_and_publish_gate() {
    let (app, _dir) = boot().await;
    let owner = setup_and_login(&app).await;

    // A member holds model.write but not model.approve.
    let (status, invited) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/users",
        Some(json!({
            "email": "member-restore-guard@example.com",
            "password": "password-password-2",
            "display_name": "Member Restore Guard",
            "role": "member"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{invited}");
    let member = login_as(
        &app,
        "member-restore-guard@example.com",
        "password-password-2",
    )
    .await;

    let (_, project) = call(
        &app,
        &owner,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Restore Lifecycle Guard"})),
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (status, model) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "Restore Guard Model", "description": "initial"})),
    )
    .await;
    assert!(
        matches!(status, StatusCode::OK | StatusCode::CREATED),
        "{model}"
    );
    let model_id = model["id"].as_str().unwrap().to_string();

    let set_arch = |token: String, node_id: &'static str| {
        let app = app.clone();
        let model_id = model_id.clone();
        async move {
            let (st, body) = call(
                &app,
                &token,
                "PUT",
                &format!("/api/v1/threat-models/{model_id}/architecture"),
                Some(json!({
                    "elements": [
                        {"id": "api", "type": "process", "name": "API"},
                        {"id": node_id, "type": "process", "name": node_id}
                    ],
                    "flows": [],
                    "boundaries": []
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "set_arch({node_id}): {body}");
        }
    };

    let take_snapshot = |token: String, name: &'static str| {
        let app = app.clone();
        let model_id = model_id.clone();
        async move {
            let (st, body) = call(
                &app,
                &token,
                "POST",
                &format!("/api/v1/threat-models/{model_id}/snapshots"),
                Some(json!({"name": name})),
            )
            .await;
            assert!(
                matches!(st, StatusCode::OK | StatusCode::CREATED),
                "take_snapshot({name}): {body}"
            );
            body["id"].as_str().unwrap().to_string()
        }
    };

    let element_ids = || {
        let app = app.clone();
        let owner = owner.clone();
        let model_id = model_id.clone();
        async move {
            let (st, arch) = call(
                &app,
                &owner,
                "GET",
                &format!("/api/v1/threat-models/{model_id}/architecture"),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{arch}");
            let mut ids: Vec<String> = arch["elements"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["id"].as_str().unwrap().to_string())
                .collect();
            ids.sort();
            ids
        }
    };

    let model_status = || {
        let app = app.clone();
        let owner = owner.clone();
        let model_id = model_id.clone();
        async move {
            let (st, m) = call(
                &app,
                &owner,
                "GET",
                &format!("/api/v1/threat-models/{model_id}"),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{m}");
            m["status"].as_str().unwrap().to_string()
        }
    };

    // 1. Capture snapshots across draft -> in_review -> approved -> published (clean & blocked).
    set_arch(owner.clone(), "draft_node").await;
    let draft_snap = take_snapshot(owner.clone(), "draft-snap").await;

    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "in_review"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    set_arch(owner.clone(), "in_review_node").await;
    let in_review_snap = take_snapshot(owner.clone(), "in-review-snap").await;

    // Confirm member cannot approve via transition directly.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "approved"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "approved"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    set_arch(owner.clone(), "approved_node").await;
    let approved_snap = take_snapshot(owner.clone(), "approved-snap").await;

    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "published"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    set_arch(owner.clone(), "published_clean_node").await;
    let published_clean_snap = take_snapshot(owner.clone(), "published-clean-snap").await;

    // Add a release-gate blocker (open high DREAD risk) after publish and snapshot while published.
    let (st, high_risk) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/risks"),
        Some(json!({
            "title": "Post-Publish High Risk",
            "breakdown": {
                "method": "dread",
                "factors": [
                    {"factor": "damage", "value": 8},
                    {"factor": "reproducibility", "value": 8},
                    {"factor": "exploitability", "value": 8},
                    {"factor": "affected_users", "value": 8},
                    {"factor": "discoverability", "value": 8}
                ]
            }
        })),
    )
    .await;
    assert!(
        matches!(st, StatusCode::OK | StatusCode::CREATED),
        "{high_risk}"
    );
    let high_risk_id = high_risk["id"].as_str().unwrap().to_string();
    set_arch(owner.clone(), "published_blocked_node").await;
    let published_blocked_snap = take_snapshot(owner.clone(), "published-blocked-snap").await;

    // Move model back to in_review with distinct live architecture and clean risks.
    let (st, _) = call(
        &app,
        &owner,
        "DELETE",
        &format!("/api/v1/risks/{high_risk_id}"),
        None,
    )
    .await;
    assert!(matches!(st, StatusCode::OK | StatusCode::NO_CONTENT));
    let (st, _) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "archived"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "draft"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/transition"),
        Some(json!({"status": "in_review"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    set_arch(owner.clone(), "live_node").await;
    assert_eq!(model_status().await, "in_review");
    assert_eq!(element_ids().await, vec!["api", "live_node"]);

    // 2. Member restoring an approved snapshot onto an in_review model -> 403, no mutation.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{approved_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(model_status().await, "in_review");
    assert_eq!(element_ids().await, vec!["api", "live_node"]);

    // 3. Member restoring a published snapshot onto a non-published model -> 403, no mutation.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{published_clean_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(model_status().await, "in_review");
    assert_eq!(element_ids().await, vec!["api", "live_node"]);

    // 4. Member restoring draft and in_review snapshots -> 200 still works.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{draft_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(model_status().await, "draft");
    assert_eq!(element_ids().await, vec!["api", "draft_node"]);

    // Member still cannot restore approved onto draft -> 403, no mutation.
    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{approved_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(model_status().await, "draft");
    assert_eq!(element_ids().await, vec!["api", "draft_node"]);

    let (st, body) = call(
        &app,
        &member,
        "POST",
        &format!("/api/v1/snapshots/{in_review_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(model_status().await, "in_review");
    assert_eq!(element_ids().await, vec!["api", "in_review_node"]);

    // 5. Owner restoring an approved snapshot -> 200, status becomes approved.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/snapshots/{approved_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(model_status().await, "approved");
    assert_eq!(element_ids().await, vec!["api", "approved_node"]);

    // 6. Owner restoring a blocked published snapshot from approved -> 400, no mutation.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/snapshots/{published_blocked_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let msg = body.to_string();
    assert!(
        msg.contains("cannot publish while the release gate blocks it")
            && msg.contains("open_high_risk"),
        "expected release gate blocker message: {body}"
    );
    assert_eq!(model_status().await, "approved");
    assert_eq!(element_ids().await, vec!["api", "approved_node"]);

    // 7. Owner restoring a clean published snapshot -> 200, status becomes published.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/snapshots/{published_clean_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(model_status().await, "published");
    assert_eq!(element_ids().await, vec!["api", "published_clean_node"]);

    // 8. Even when the model is already published, restoring a published snapshot with a
    // release-gate blocker is refused with 400 and leaves architecture and status untouched.
    let (st, body) = call(
        &app,
        &owner,
        "POST",
        &format!("/api/v1/snapshots/{published_blocked_snap}/restore"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let msg = body.to_string();
    assert!(
        msg.contains("cannot publish while the release gate blocks it")
            && msg.contains("open_high_risk"),
        "expected release gate blocker message while published: {body}"
    );
    assert_eq!(model_status().await, "published");
    assert_eq!(element_ids().await, vec!["api", "published_clean_node"]);
}

#[tokio::test]
async fn security_requirement_from_candidate_carries_catalog_objective_and_procedure_and_round_trips(
) {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;

    let (st, project) = call(
        &app,
        &token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "SR Catalog Project"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{project}");
    let project_id = project["id"].as_str().unwrap();

    let (st, model) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/projects/{project_id}/threat-models"),
        Some(json!({"name": "SR Catalog Model", "profile": "web-api"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{model}");
    let model_id = model["id"].as_str().unwrap();

    let example = include_str!("../examples/example-threat-model.yaml");
    let (st, draft) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/import"),
        Some(json!({"format": "yaml", "content": example})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{draft}");
    let (st, committed) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{committed}");

    let (st, analyzed) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{analyzed}");

    let (st, cands) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/candidates"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cands}");
    let cand = cands
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["recommendations_json"]
                .as_str()
                .unwrap_or("")
                .contains("Apply control `")
        })
        .expect("expected a candidate recommending a built-in control");
    let cand_id = cand["id"].as_str().unwrap();
    let recs: Vec<String> =
        serde_json::from_str(cand["recommendations_json"].as_str().unwrap()).unwrap();
    let control_id = recs
        .iter()
        .find_map(|r| {
            r.strip_prefix("Apply control `")
                .and_then(|s| s.strip_suffix('`'))
        })
        .expect("control id in recommendation");

    let (st, catalog_rows) = call(&app, &token, "GET", "/api/v1/control-catalog", None).await;
    assert_eq!(st, StatusCode::OK, "{catalog_rows}");
    let catalog_entry = catalog_rows
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["control_id"].as_str() == Some(control_id))
        .expect("control in built-in catalog");
    let expected_name = catalog_entry["name"].as_str().unwrap();
    let expected_objective = catalog_entry["objective"].as_str().unwrap();
    let expected_procedure = catalog_entry["verification_procedure"].as_str().unwrap();
    assert!(!expected_objective.is_empty());
    assert!(!expected_procedure.is_empty());
    assert_ne!(expected_objective, control_id);

    // Accept the candidate and verify the auto-generated security requirement carries catalog data.
    let (st, accepted) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/candidates/{cand_id}/accept"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");

    let (st, reqs) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/security-requirements"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reqs}");
    let req_row = reqs
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["statement"].as_str() == Some(expected_objective))
        .unwrap_or_else(|| panic!("expected requirement with catalog objective in {reqs}"));
    let req_id = req_row["id"].as_str().unwrap();
    assert!(
        req_row["title"].as_str().unwrap().contains(expected_name),
        "expected title to contain catalog name {expected_name}: {req_row}"
    );
    assert_eq!(req_row["statement"], expected_objective, "{req_row}");
    assert_eq!(
        req_row["verification_procedure"], expected_procedure,
        "{req_row}"
    );

    // The technical report includes the generated requirement with its catalog statement.
    let (st, tech) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/reports"),
        Some(json!({"kind": "technical", "format": "markdown"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tech}");
    let report_body = tech["body"].as_str().unwrap();
    assert!(
        report_body.contains("## Security Requirements"),
        "{report_body}"
    );
    assert!(report_body.contains(expected_objective), "{report_body}");

    // Grab an architecture element id to test PATCH editing of element_ids and all mutable fields.
    let (st, arch) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_id}/architecture"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{arch}");
    let first_el_id = arch["elements"].as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, patched) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/security-requirements/{req_id}"),
        Some(json!({
            "title": "Enforce gateway authentication",
            "statement": "Every internet-facing route must verify a signed OIDC token before forwarding.",
            "rationale": "Prevents unauthenticated callers from invoking internal APIs.",
            "priority": "critical",
            "element_ids": [first_el_id],
            "verification_method": "security_test",
            "verification_procedure": "Send unauthenticated GET /orders and assert 401."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{patched}");
    assert_eq!(patched["title"], "Enforce gateway authentication");
    assert_eq!(
        patched["statement"],
        "Every internet-facing route must verify a signed OIDC token before forwarding."
    );
    assert_eq!(
        patched["rationale"],
        "Prevents unauthenticated callers from invoking internal APIs."
    );
    assert_eq!(patched["priority"], "critical");
    assert_eq!(patched["verification_method"], "security_test");
    assert_eq!(
        patched["verification_procedure"],
        "Send unauthenticated GET /orders and assert 401."
    );
    let patched_els: Vec<String> =
        serde_json::from_str(patched["element_ids_json"].as_str().unwrap()).unwrap();
    assert_eq!(patched_els, vec![first_el_id]);

    // Clearing an optional field with an empty string clears it rather than keeping stale text.
    let (st, cleared) = call(
        &app,
        &token,
        "PATCH",
        &format!("/api/v1/security-requirements/{req_id}"),
        Some(json!({"rationale": ""})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cleared}");
    assert!(cleared["rationale"].is_null(), "{cleared}");

    // Link evidence and verify with method, procedure, and notes.
    let (st, ev) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_id}/evidence"),
        Some(json!({
            "kind": "note",
            "title": "Auth integration test output",
            "body": "401 returned for unauthenticated request",
            "related_type": "requirement",
            "related_id": req_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ev}");

    let (st, verified) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/security-requirements/{req_id}/verify"),
        Some(json!({
            "result": "pass",
            "method": "dast",
            "procedure": "Run staging DAST auth checks and confirm 401 on all protected routes.",
            "notes": "Verified against build 2026.12.31 in staging."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["verification_method"], "dast");
    assert_eq!(
        verified["verification_procedure"],
        "Run staging DAST auth checks and confirm 401 on all protected routes."
    );
    assert!(verified["verified_at"].is_string(), "{verified}");
}

#[tokio::test]
async fn patch_threat_updates_affected_elements_within_its_model() {
    let (app, _dir) = boot().await;
    let token = setup_and_login(&app).await;
    let example = include_str!("../examples/example-threat-model.yaml");

    let (st, project) = call(
        &app,
        &token,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Threat elements"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{project}");
    let project_id = project["id"].as_str().unwrap().to_string();

    let mut models = Vec::new();
    for name in ["Elements A", "Elements B"] {
        let (st, model) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": name, "profile": "web-api"})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{model}");
        let model_id = model["id"].as_str().unwrap().to_string();
        let (st, draft) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({"format": "yaml", "content": example})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{draft}");
        let (st, committed) = call(
            &app,
            &token,
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{committed}");
        models.push(model_id);
    }
    let model_a = models[0].clone();
    let model_b = models[1].clone();

    let element_ids = |architecture: &Value| -> Vec<String> {
        architecture["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|el| el["id"].as_str().unwrap().to_string())
            .collect()
    };
    let (st, arch_a) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_a}/architecture"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{arch_a}");
    let (st, arch_b) = call(
        &app,
        &token,
        "GET",
        &format!("/api/v1/threat-models/{model_b}/architecture"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{arch_b}");
    let ids_a = element_ids(&arch_a);
    let ids_b = element_ids(&arch_b);
    assert!(ids_a.len() >= 2, "{arch_a}");
    let foreign = ids_b
        .iter()
        .find(|id| !ids_a.contains(id))
        .cloned()
        .expect("model B needs an element that model A does not have");

    // A manual threat recorded without elements starts unlinked.
    let (st, created) = call(
        &app,
        &token,
        "POST",
        &format!("/api/v1/threat-models/{model_a}/threats"),
        Some(json!({"title": "Operator replays a captured webhook"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{created}");
    let threat_id = created["id"].as_str().unwrap().to_string();
    let threat_path = format!("/api/v1/threats/{threat_id}");
    let linked = |threat: &Value| -> Vec<String> {
        serde_json::from_str(threat["affected_element_ids_json"].as_str().unwrap()).unwrap()
    };
    assert!(linked(&created).is_empty(), "{created}");

    // Linking elements persists them, dropping duplicates and blanks.
    let (st, patched) = call(
        &app,
        &token,
        "PATCH",
        &threat_path,
        Some(json!({"affected_element_ids": [ids_a[0], ids_a[1], ids_a[0], "  "]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{patched}");
    assert_eq!(linked(&patched), vec![ids_a[0].clone(), ids_a[1].clone()]);
    assert_eq!(patched["status"], "open", "{patched}");

    // Unknown and cross-model element ids are refused without changing the stored links.
    for bad in ["not-on-this-model".to_string(), foreign.clone()] {
        let (st, refused) = call(
            &app,
            &token,
            "PATCH",
            &threat_path,
            Some(json!({"status": "closed", "affected_element_ids": [ids_a[1], bad]})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {refused}");
        let (_, threats) = call(
            &app,
            &token,
            "GET",
            &format!("/api/v1/threat-models/{model_a}/threats"),
            None,
        )
        .await;
        let row = threats
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == threat_id.as_str())
            .unwrap()
            .clone();
        assert_eq!(
            linked(&row),
            vec![ids_a[0].clone(), ids_a[1].clone()],
            "{row}"
        );
        assert_eq!(
            row["status"], "open",
            "a refused patch must not change status: {row}"
        );
    }

    // Omitting affected_element_ids leaves the links as they are.
    let (st, status_only) = call(
        &app,
        &token,
        "PATCH",
        &threat_path,
        Some(json!({"status": "in_progress"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status_only}");
    assert_eq!(status_only["status"], "in_progress", "{status_only}");
    assert_eq!(
        linked(&status_only),
        vec![ids_a[0].clone(), ids_a[1].clone()]
    );

    // Replacing the links keeps only what was sent.
    let (st, replaced) = call(
        &app,
        &token,
        "PATCH",
        &threat_path,
        Some(json!({"affected_element_ids": [ids_a[1]]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replaced}");
    assert_eq!(linked(&replaced), vec![ids_a[1].clone()]);

    // An empty list unlinks every element.
    let (st, cleared) = call(
        &app,
        &token,
        "PATCH",
        &threat_path,
        Some(json!({"affected_element_ids": []})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cleared}");
    assert!(linked(&cleared).is_empty(), "{cleared}");

    // A patch that names nothing to change is still refused.
    let (st, empty) = call(&app, &token, "PATCH", &threat_path, Some(json!({}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{empty}");
}
