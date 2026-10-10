use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use threat_forge::api;
use threat_forge::application;
use threat_forge::config::AppConfig;
use threat_forge::db;
use threat_forge::state::AppState;

struct TestApp {
    _dir: TempDir,
    router: axum::Router,
    token: String,
}

impl TestApp {
    async fn spawn() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let pool = db::open_path(&db_path).await.unwrap();
        let config = AppConfig {
            bind: "127.0.0.1:0".into(),
            data_dir: dir.path().to_path_buf(),
            database_url: String::new(),
            db_max_connections: 8,
            dev: false,
            session_ttl_hours: 12,
            mfa_encryption_key: None,
        };
        let state = AppState::new(pool, config);
        application::spawn_workers(state.clone());
        Self {
            _dir: dir,
            router: api::router(state),
            token: String::new(),
        }
    }

    async fn call(&self, req: Request<Body>) -> (StatusCode, Value) {
        let response = self.router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(json!({}));
        (status, json)
    }

    async fn json(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let req = builder
            .body(
                body.map(|v| Body::from(v.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        self.call(req).await
    }
}

#[tokio::test]
async fn health_ok() {
    let app = TestApp::spawn().await;
    let (status, body) = app.json("GET", "/api/v1/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn dev_cors_router_does_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("dev.db")).await.unwrap();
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
    let router = api::router(state);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/health")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn openapi_and_embedded_ui_are_served() {
    let app = TestApp::spawn().await;
    let (status, body) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.get("openapi").is_some() || body.get("info").is_some(),
        "{body}"
    );

    let req = Request::builder()
        .method("GET")
        .uri("/")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&bytes);
    assert!(
        html.contains("Threat Modeling") || html.contains("root") || html.contains("<div"),
        "{html}"
    );
}

#[tokio::test]
async fn unknown_api_routes_return_json_not_html() {
    let app = TestApp::spawn().await;
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/definitely-missing")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        !body.to_ascii_lowercase().contains("<!doctype"),
        "api fallback must not return SPA HTML: {body}"
    );
    let json: Value = serde_json::from_str(&body).expect("json body");
    assert_eq!(json["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn mvp_closed_loop_and_tenant_isolation() {
    let mut app = TestApp::spawn().await;

    let (status, body) = app
        .json(
            "POST",
            "/api/v1/setup",
            Some(json!({
                "organization_name": "Forge",
                "email": "owner@example.com",
                "password": "password123",
                "display_name": "Owner"
            })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    app.token = token.clone();

    let (status, body) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "API Platform", "description": "MVP"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let project_id = body["id"].as_str().unwrap();

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Checkout API", "environment": "production"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let model_id = body["id"].as_str().unwrap().to_string();

    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({"content": example})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Committing a canonical file writes its captured identity back, so the model is
    // renamed to the imported name instead of keeping the creation-time name.
    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Example REST API", "{body}");

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/validate"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let issues = body["issues"].as_array().unwrap();
    assert!(!issues.iter().any(|i| i["level"] == "error"), "{issues:?}");

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "succeeded", "{body}");

    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let candidates = body.as_array().unwrap();
    assert!(
        candidates
            .iter()
            .any(|c| c["rule_id"] == "api.missing-authentication"),
        "{candidates:?}"
    );
    let candidate_id = candidates[0]["id"].as_str().unwrap();

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "accepted");

    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.as_array().unwrap().is_empty());

    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.as_array().unwrap().is_empty());

    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.as_array().unwrap().is_empty());

    let (status, body) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let risks = body.as_array().unwrap();
    assert!(!risks.is_empty());
    assert!(risks[0]["calculated_score"].as_i64().unwrap() >= 1);

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report = body["body"].as_str().unwrap();
    assert!(report.contains("Example REST API"), "{report}");
    assert!(
        !report.contains("See evidence records attached to the model."),
        "{report}"
    );
    assert!(
        report.contains("internet exposed")
            || report.contains("Unauthenticated")
            || report.contains("authentication"),
        "{report}"
    );

    let (status, body) = app
        .json("GET", "/api/v1/audit-events", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = body.as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["action"] == "setup" || e["action"] == "create"),
        "{events:?}"
    );

    let job_id = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/analysis-runs"),
            None,
            Some(&token),
        )
        .await
        .1
        .as_array()
        .and_then(|runs| runs.first())
        .and_then(|run| run["job_id"].as_str())
        .unwrap()
        .to_string();
    let sse = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/jobs/{job_id}/events"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let sse_response = app.router.clone().oneshot(sse).await.unwrap();
    assert_eq!(sse_response.status(), StatusCode::OK);
    let ctype = sse_response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ctype.starts_with("text/event-stream"), "{ctype}");

    // Second tenant cannot read the first org's model by ID.
    let other_dir = tempfile::tempdir().unwrap();
    let other_pool = db::open_path(&other_dir.path().join("other.db"))
        .await
        .unwrap();
    let other_state = AppState::new(
        other_pool,
        AppConfig {
            bind: "127.0.0.1:0".into(),
            data_dir: other_dir.path().to_path_buf(),
            database_url: String::new(),
            db_max_connections: 8,
            dev: false,
            session_ttl_hours: 12,
            mfa_encryption_key: None,
        },
    );
    let other_router = api::router(other_state.clone());
    application::setup(
        &other_state,
        application::SetupRequest {
            organization_name: "Other".into(),
            email: "other@example.com".into(),
            password: "password123".into(),
            display_name: "Other".into(),
        },
    )
    .await
    .unwrap();
    let login = application::login(
        &other_state,
        application::LoginRequest {
            email: "other@example.com".into(),
            password: "password123".into(),
        },
        None,
    )
    .await
    .unwrap();
    let application::LoginOutcome::Session(login) = login else {
        panic!("expected a session when the account has no second factor");
    };

    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/threat-models/{model_id}"))
        .header("authorization", format!("Bearer {}", login.token))
        .body(Body::empty())
        .unwrap();
    let response = other_router.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cli_file_analyze_example_has_findings() {
    let yaml = include_str!("../examples/example-threat-model.yaml");
    let (issues, hits) = application::file_analyze(yaml).unwrap();
    assert!(!threat_forge::engines::validation::has_errors(&issues));
    assert!(hits
        .iter()
        .any(|h| h.rule_id == "api.missing-authentication"));
}

#[tokio::test]
async fn cli_file_export_rewrites_wrappers_and_rejects_pdf() {
    let yaml = include_str!("../examples/example-threat-model.yaml");
    let markdown = format!("```yaml\n{yaml}```\n");
    let html = application::file_export(&markdown, "html").unwrap();
    assert!(html.contains("<pre>"), "{html}");
    let (issues, _) = application::file_analyze(&html).unwrap();
    assert!(!threat_forge::engines::validation::has_errors(&issues));
    let err = application::file_export(yaml, "pdf").unwrap_err();
    assert!(err.to_string().to_lowercase().contains("deferred"), "{err}");
    let model = application::file_model(&markdown).unwrap();
    assert!(model.elements.iter().any(|el| el.id == "api"));
}
