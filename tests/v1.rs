use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use threat_modeling::api;
use threat_modeling::application;
use threat_modeling::config::AppConfig;
use threat_modeling::db;
use threat_modeling::state::AppState;

struct TestApp {
    _dir: TempDir,
    router: axum::Router,
    token: String,
}

impl TestApp {
    async fn spawn() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pool = db::open_path(&dir.path().join("test.db")).await.unwrap();
        let state = AppState::new(
            pool,
            AppConfig {
                bind: "127.0.0.1:0".into(),
                data_dir: dir.path().to_path_buf(),
                database_url: String::new(),
                dev: false,
                session_ttl_hours: 12,
            },
        );
        application::spawn_workers(state.clone());
        Self {
            _dir: dir,
            router: api::router(state),
            token: String::new(),
        }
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
        let response = self.router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(json!({}));
        (status, json)
    }

    async fn setup(&mut self) {
        let (_, body) = self
            .json(
                "POST",
                "/api/v1/setup",
                Some(json!({
                    "organization_name": "Acme",
                    "email": "owner@example.com",
                    "password": "password123",
                    "display_name": "Owner"
                })),
                None,
            )
            .await;
        self.token = body["token"].as_str().unwrap().to_string();
    }
}

#[tokio::test]
async fn v1_token_dashboard_template_and_lifecycle() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dash["projects"], 0);

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "API", "description": "v1"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "API model", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, templates) = app
        .json("GET", "/api/v1/templates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(templates
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["id"] == "tmpl-rest-api"));

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/apply-template"),
            Some(json!({"template_id": "tmpl-rest-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "in_review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, created) = app
        .json(
            "POST",
            "/api/v1/api-tokens",
            Some(json!({"name": "ci"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let api_token = created["token"].as_str().unwrap();
    let (status, me) = app
        .json("GET", "/api/v1/auth/me", None, Some(api_token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["email"], "owner@example.com");

    let (status, packs) = app
        .json("GET", "/api/v1/rule-packs", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = packs
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pack_id"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"web"));
    assert!(names.contains(&"cloud"));
    assert!(names.contains(&"container"));

    let (status, plugins) = app.json("GET", "/api/v1/plugins", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!plugins.as_array().unwrap().is_empty());

    let (status, roles) = app.json("GET", "/api/v1/roles", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(roles
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "owner"));

    let (status, created_role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({
                "name": "contractor",
                "description": "limited",
                "permissions": ["project.read", "model.read"]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created_role["name"], "contractor");

    let (status, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(models
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["name"] == "Default 5x5"));

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Compact 3x3",
                "definition": {"likelihood":[1,2,3],"impact":[1,2,3]},
                "is_default": false
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, team) = app
        .json(
            "POST",
            "/api/v1/teams",
            Some(json!({"name": "SecEng"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "viewer@example.com",
                "password": "password123",
                "display_name": "Viewer",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let viewer_id = invited["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/teams/{}/members", team["id"].as_str().unwrap()),
            Some(json!({"user_id": viewer_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(spec_text.contains("/api/v1/dashboard"));
    assert!(spec_text.contains("/api/v1/api-tokens"));
    assert!(spec_text.contains("/api/v1/risk-models"));
}

#[tokio::test]
async fn v1_snapshot_restore_and_remediation() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Pay", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "m", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/apply-template"),
            Some(json!({"template_id": "tmpl-rest-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "baseline"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let snap_id = snap["id"].as_str().unwrap();

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let first = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{first}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, tasks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remediation"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!tasks.as_array().unwrap().is_empty());

    let (_, revs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/revisions"),
            None,
            Some(&token),
        )
        .await;
    let revs = revs.as_array().unwrap();
    assert!(revs.len() >= 2);
    let from = revs[revs.len() - 1]["id"].as_str().unwrap();
    let to = revs[0]["id"].as_str().unwrap();
    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(diff.get("added_elements").is_some());
}

#[tokio::test]
async fn v1_project_role_override_grants_write() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Scoped", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "m", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "view@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    let viewer_id = invited["id"].as_str().unwrap();
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "view@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer_token = login["token"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(viewer_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/members"),
            Some(json!({"user_id": viewer_id, "role_id": "role-security-engineer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(viewer_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn architecture_infers_membership_and_boundary_crossing() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "API", "description": "canvas"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Canvas model", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, body) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "internet", "type": "external_entity", "name": "Internet", "position": {"x": 48, "y": 140}},
                    {"id": "api", "type": "process", "name": "API", "position": {"x": 280, "y": 140}}
                ],
                "flows": [
                    {
                        "id": "flow-1",
                        "source_id": "internet",
                        "target_id": "api",
                        "protocol": "HTTP",
                        "encryption": {"enabled": false}
                    }
                ],
                "boundaries": [
                    {"id": "prod", "name": "Production", "position": {"x": 220, "y": 48}, "size": {"width": 520, "height": 280}}
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let memberships = body["memberships"].as_array().unwrap();
    assert!(
        memberships
            .iter()
            .any(|m| m["boundary_id"] == "prod" && m["element_id"] == "api"),
        "{memberships:?}"
    );
    assert!(
        !memberships.iter().any(|m| m["element_id"] == "internet"),
        "{memberships:?}"
    );
    let flow = body["flows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "flow-1")
        .unwrap();
    assert_eq!(flow["crosses_trust_boundary"], true, "{flow}");
}

#[tokio::test]
async fn architecture_keeps_nested_boundaries_when_child_is_listed_first() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Cloud", "description": "nested zones"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Nested cloud", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, body) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [],
                "flows": [],
                "boundaries": [
                    {
                        "id": "cluster",
                        "name": "Cluster",
                        "parent_id": "vpc",
                        "position": {"x": 60, "y": 60},
                        "size": {"width": 280, "height": 180}
                    },
                    {
                        "id": "vpc",
                        "name": "VPC",
                        "position": {"x": 36, "y": 36},
                        "size": {"width": 640, "height": 420}
                    }
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let zones = body["boundaries"].as_array().unwrap();
    assert_eq!(zones.len(), 2, "{zones:?}");
    let cluster = zones.iter().find(|z| z["id"] == "cluster").unwrap();
    let vpc = zones.iter().find(|z| z["id"] == "vpc").unwrap();
    assert_eq!(cluster["parent_id"], "vpc", "{cluster}");
    assert!(vpc["parent_id"].is_null(), "{vpc}");
}

#[tokio::test]
async fn threat_model_persists_modeling_profile() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Cloud", "description": "profile"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (status, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Cloud model", "environment": "production", "profile": "cloud-native"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{model}");
    assert_eq!(model["profile"], "cloud");
    let model_id = model["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "sdl"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["profile"], "sdl");
    let (status, rejected) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "attck"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
}
