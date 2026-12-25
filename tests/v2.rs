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
    assert_eq!(body["version"], "2.0.2");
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
