use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use threat_forge::api;
use threat_forge::application;
use threat_forge::config::AppConfig;
use threat_forge::db;
use threat_forge::state::AppState;

/// Base64 of 32 x 0x07 bytes: a valid `THREAT_FORGE_ENCRYPTION_KEY` for TOTP tests.
const TEST_MFA_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

struct TestApp {
    _dir: TempDir,
    router: axum::Router,
    token: String,
    pool: threat_forge::db::DbPool,
}

impl TestApp {
    async fn spawn() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pool = db::open_path(&dir.path().join("test.db")).await.unwrap();
        let state = AppState::new(
            pool.clone(),
            AppConfig {
                bind: "127.0.0.1:0".into(),
                data_dir: dir.path().to_path_buf(),
                database_url: String::new(),
                db_max_connections: 8,
                dev: false,
                session_ttl_hours: 12,
                mfa_encryption_key: Some(TEST_MFA_KEY.to_string()),
            },
        );
        application::spawn_workers(state.clone());
        Self {
            _dir: dir,
            router: api::router(state),
            token: String::new(),
            pool,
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

    async fn bytes(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let req = builder.body(Body::empty()).unwrap();
        let response = self.router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, bytes.to_vec())
    }

    async fn multipart(
        &self,
        path: &str,
        token: Option<&str>,
        fields: &[(&str, &str)],
        file: Option<(&str, &str, &[u8])>,
    ) -> (StatusCode, Value) {
        let boundary = "tm-test-boundary";
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        if let Some((name, filename, bytes)) = file {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(b"Content-Type: text/plain\r\n\r\n");
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let mut builder = Request::builder().method("POST").uri(path).header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        );
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let req = builder.body(Body::from(body)).unwrap();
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

    async fn import_and_commit(
        &self,
        token: &str,
        model_id: &str,
        content: &str,
    ) -> (StatusCode, Value) {
        let (status, draft) = self
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/import"),
                Some(json!({ "content": content })),
                Some(token),
            )
            .await;
        if status != StatusCode::OK {
            return (status, draft);
        }
        self.json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
            Some(json!({})),
            Some(token),
        )
        .await
    }
}

/// A DREAD breakdown whose five factors add up to `total`, spread as evenly as the 1..10 range
/// allows. Tests that only care which band a risk lands in state the total they mean.
fn dread(total: i64) -> Value {
    let mut remaining = total;
    let mut values: Vec<i64> = Vec::new();
    for slot in 0..5 {
        let rest = 5 - slot - 1;
        let value = (remaining - rest).clamp(1, 10);
        values.push(value);
        remaining -= value;
    }
    json!({
        "method": "dread",
        "factors": [
            {"factor": "damage", "value": values[0]},
            {"factor": "reproducibility", "value": values[1]},
            {"factor": "exploitability", "value": values[2]},
            {"factor": "affected_users", "value": values[3]},
            {"factor": "discoverability", "value": values[4]},
        ],
    })
}

/// A Likelihood x Impact breakdown: the product of the two axes is the score.
fn matrix(likelihood: i64, impact: i64) -> Value {
    json!({"method": "matrix", "likelihood": likelihood, "impact": impact})
}

/// A CVSS v3.1 breakdown. The eight base metrics are the specification's, so a test can state the
/// vector it means and let the engine derive the base score.
fn cvss(vector: &str) -> Value {
    let mut value = serde_json::Map::new();
    value.insert("method".into(), json!("cvss_31"));
    for part in vector.split('/').skip(1) {
        let (abbreviation, code) = part.split_once(':').expect("metric:value");
        let key = match abbreviation {
            "AV" => "attack_vector",
            "AC" => "attack_complexity",
            "PR" => "privileges_required",
            "UI" => "user_interaction",
            "S" => "scope",
            "C" => "confidentiality",
            "I" => "integrity",
            "A" => "availability",
            other => panic!("unknown CVSS abbreviation {other}"),
        };
        let metric = threat_forge::engines::risk::CVSS31_METRICS
            .iter()
            .find(|metric| metric.key == key)
            .expect("known metric");
        let stored = threat_forge::engines::risk::cvss31_value(key, code)
            .unwrap_or_else(|| panic!("unknown code {code} for {key}"));
        assert!(metric.values.contains(&stored));
        value.insert(key.into(), json!(stored));
    }
    Value::Object(value)
}

/// A risk body with one factor deliberately out of the 1..10 range.
fn dread_out_of_range() -> Value {
    json!({
        "method": "dread",
        "factors": [
            {"factor": "damage", "value": 11},
            {"factor": "reproducibility", "value": 2},
            {"factor": "exploitability", "value": 2},
            {"factor": "affected_users", "value": 2},
            {"factor": "discoverability", "value": 2},
        ],
    })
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
        .any(|m| m["name"] == "Default DREAD"));

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Compact DREAD",
                "definition": {
                    "factors": ["damage", "reproducibility", "exploitability", "affected_users", "discoverability"],
                    "bands": [
                        {"max": 14, "level": "low"},
                        {"max": 30, "level": "medium"},
                        {"max": 40, "level": "critical"}
                    ]
                },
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
    let (status, member) = app
        .json(
            "POST",
            &format!("/api/v1/teams/{}/members", team["id"].as_str().unwrap()),
            Some(json!({"user_id": viewer_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{member}");
    assert_eq!(member["user_id"], viewer_id);
    // A team roster entry carries no role: teams group people and grant nothing.
    assert!(member.get("role_id").is_none(), "{member}");

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(spec_text.contains("/api/v1/dashboard"));
    assert!(spec_text.contains("\"/api/v1/candidates\""));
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
    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/projects/{project_id}/members"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let viewer_row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["email"] == "view@example.com")
        .expect("viewer membership row");
    assert_eq!(viewer_row["role_name"], "security_engineer");
    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/projects/{project_id}/members/{viewer_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/unlock"),
            None,
            Some(viewer_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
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

#[tokio::test]
async fn analyze_uses_threat_model_profile_to_select_rule_packs() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Kits", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");

    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Kit model", "environment": "production", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["status"], "succeeded", "{run}");
    assert_eq!(
        run["rule_pack_version"], "core@1.0.0+stride@1.0.0+identity@1.0.0+attack@1.0.0",
        "{run}"
    );
    let (_, sdl_cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let sdl_ids: Vec<&str> = sdl_cands
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .map(|c| c["rule_id"].as_str().unwrap())
        .collect();
    assert!(
        sdl_ids.contains(&"stride.spoofing-unauthenticated-entry"),
        "{sdl_ids:?}"
    );
    assert!(
        !sdl_ids.contains(&"web.missing-csrf-protection"),
        "{sdl_ids:?}"
    );
    assert!(
        !sdl_ids.contains(&"api.missing-authentication"),
        "{sdl_ids:?}"
    );

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "web-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["profile"], "web-api");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert!(
        run["rule_pack_version"]
            .as_str()
            .unwrap()
            .contains("web@1.0.0"),
        "{run}"
    );
    let (_, web_cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let web_ids: Vec<&str> = web_cands
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .map(|c| c["rule_id"].as_str().unwrap())
        .collect();
    assert!(
        web_ids.contains(&"api.missing-authentication"),
        "{web_ids:?}"
    );
    assert!(
        !web_ids.contains(&"stride.disclosure-public-data-store"),
        "{web_ids:?}"
    );
    assert!(
        web_cands.as_array().unwrap().iter().any(|c| {
            c["rule_id"] == "api.missing-authentication"
                && c["rule_pack_version"] == run["rule_pack_version"]
        }),
        "{web_cands}"
    );
}

#[tokio::test]
async fn sdl_analyze_emits_stride_tie_candidates() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "SDL TIE", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "SDL flags", "environment": "production", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let yaml = r#"
schema_version: "1.0"
id: tm-sdl-tie
name: SDL flags
environment: production
elements:
  - id: actor
    type: external_entity
    name: User
    position: { x: 40, y: 80 }
  - id: proc
    type: process
    name: App
    position: { x: 240, y: 80 }
    properties: { internet_exposed: true, mass_assignment: true, privileged: true }
  - id: store
    type: data_store
    name: Records
    position: { x: 440, y: 80 }
    properties: { public: true }
flows:
  - id: f1
    source_id: actor
    target_id: proc
    protocol: HTTPS
    encryption: { enabled: true }
  - id: f2
    source_id: proc
    target_id: store
    protocol: SQL
    encryption: { enabled: true }
boundaries: []
"#;
    let (status, imported) = app.import_and_commit(&token, model_id, yaml).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["status"], "succeeded", "{run}");
    let (_, cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let ids: Vec<&str> = cands
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .map(|c| c["rule_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"stride.tampering-mass-assignment"), "{ids:?}");
    assert!(
        ids.contains(&"stride.disclosure-public-data-store"),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"stride.elevation-privileged-workload"),
        "{ids:?}"
    );
}

#[tokio::test]
async fn review_and_evidence_keep_human_reasons_and_citations() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Evidence", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Review model", "environment": "production", "profile": "web-api"}),
            ),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let candidates = cands.as_array().unwrap();
    assert!(candidates.len() >= 2, "{candidates:?}");
    let reject_id = candidates[0]["id"].as_str().unwrap();
    let accept_id = candidates[1]["id"].as_str().unwrap();

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{reject_id}/reject"),
            Some(json!({"reason": ""})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{reject_id}/reject"),
            Some(json!({"reason": "compensating WAF rule already covers this path"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(
        rejected["suppression_reason"],
        "compensating WAF rule already covers this path"
    );

    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    let (_, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    let threat_id = threats.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Traffic capture",
                "body": "{\"text\":\"Observed unauthenticated call from Internet User to API Service\"}",
                "related_type": "threat",
                "related_id": threat_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    assert_eq!(evidence["related_id"], threat_id);
    let (_, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|row| { row["title"] == "Traffic capture" && row["related_id"] == threat_id }),
        "{listed}"
    );
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let (_, controls) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            None,
            Some(&token),
        )
        .await;
    assert!(!risks.as_array().unwrap().is_empty(), "{risks}");
    assert!(!controls.as_array().unwrap().is_empty(), "{controls}");
}

#[tokio::test]
async fn candidate_review_supports_severity_assignee_and_bulk_actions() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Review bulk", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Bulk review", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let pending: Vec<&str> = cands
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert!(pending.len() >= 2, "{cands}");
    let first = pending[0];
    let rest: Vec<&str> = pending[1..].to_vec();

    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "review-view@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(invited["email"], "review-view@example.com");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "review-view@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer = login["token"].as_str().unwrap();
    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/candidates/{first}"),
            Some(json!({"severity": "critical", "assignee": "Alice"})),
            Some(viewer),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "reject", "ids": rest, "reason": "not in scope"})),
            Some(viewer),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, bad) = app
        .json(
            "PATCH",
            &format!("/api/v1/candidates/{first}"),
            Some(json!({"severity": "apocalyptic"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    let (status, empty) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "accept", "ids": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty}");

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/candidates/{first}"),
            Some(json!({"severity": "critical", "assignee": "Alice"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["severity"], "critical");
    assert_eq!(patched["assignee"], "Alice");

    let (status, accepted) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "accept", "ids": [first]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["updated"].as_array().unwrap().len(), 1);
    let (_, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        threats
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["severity"] == "critical"),
        "{threats}"
    );

    let (status, rejected) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({
                "action": "reject",
                "ids": rest,
                "reason": "out of scope for this release"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    let (_, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        after
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["status"] == "candidate")
            .count()
            == 0,
        "{after}"
    );
}

#[tokio::test]
async fn cloud_and_microservice_kits_analyze_and_accept_into_domain_records() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Four kits", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();

    #[allow(clippy::too_many_arguments)]
    async fn create_analyze_accept(
        app: &mut TestApp,
        token: &str,
        project_id: &str,
        name: &str,
        profile: &str,
        yaml: &str,
        expected_rule: &str,
        unexpected: &[&str],
    ) {
        let (_, model) = app
            .json(
                "POST",
                &format!("/api/v1/projects/{project_id}/threat-models"),
                Some(json!({"name": name, "environment": "production", "profile": profile})),
                Some(token),
            )
            .await;
        let model_id = model["id"].as_str().unwrap();
        let (status, imported) = app.import_and_commit(token, model_id, yaml).await;
        assert_eq!(status, StatusCode::OK, "import {profile} {imported}");
        let (status, run) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
                Some(json!({})),
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{run}");
        assert_eq!(run["status"], "succeeded", "{run}");
        assert!(
            run["rule_pack_version"]
                .as_str()
                .unwrap_or("")
                .contains(profile.split('-').next().unwrap_or(profile)),
            "pack {} for {}",
            run["rule_pack_version"],
            profile
        );
        let (_, cands) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/candidates"),
                None,
                Some(token),
            )
            .await;
        let ids: Vec<&str> = cands
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["status"] == "candidate")
            .map(|c| c["rule_id"].as_str().unwrap())
            .collect();
        assert!(
            ids.contains(&expected_rule),
            "{profile} missing {expected_rule}: {ids:?}"
        );
        for bad in unexpected {
            assert!(
                !ids.contains(bad),
                "{profile} unexpectedly has {bad}: {ids:?}"
            );
        }
        let accept_id = cands
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["rule_id"] == expected_rule && c["status"] == "candidate")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let (status, _) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{accept_id}/accept"),
                Some(json!({})),
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, threats) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/threats"),
                None,
                Some(token),
            )
            .await;
        let (_, scenarios) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/scenarios"),
                None,
                Some(token),
            )
            .await;
        let (_, risks) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/risks"),
                None,
                Some(token),
            )
            .await;
        let (_, controls) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/controls"),
                None,
                Some(token),
            )
            .await;
        assert!(!threats.as_array().unwrap().is_empty(), "{profile} threats");
        assert!(
            !scenarios.as_array().unwrap().is_empty(),
            "{profile} scenarios"
        );
        assert!(!risks.as_array().unwrap().is_empty(), "{profile} risks");
        assert!(
            !controls.as_array().unwrap().is_empty(),
            "{profile} controls"
        );
    }

    let cloud_yaml = r#"
schema_version: "1.0"
id: tm-cloud-e2e
name: Cloud kit
environment: production
elements:
  - id: cloud-internet
    type: external_entity
    name: Internet
    position: { x: 40, y: 120 }
  - id: cloud-store
    type: data_store
    name: Public Bucket
    position: { x: 320, y: 120 }
    properties: { public: true }
  - id: cloud-worker
    type: microservice
    name: Privileged Worker
    position: { x: 320, y: 240 }
    properties: { privileged: true }
flows:
  - id: cloud-flow
    source_id: cloud-internet
    target_id: cloud-store
    protocol: HTTPS
    encryption: { enabled: true }
boundaries:
  - id: cloud-vpc
    name: VPC
    position: { x: 200, y: 40 }
    size: { width: 420, height: 320 }
    member_ids: [cloud-store, cloud-worker]
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Cloud model",
        "cloud",
        cloud_yaml,
        "stride.disclosure-public-data-store",
        &[
            "web.missing-csrf-protection",
            "stride.spoofing-unauthenticated-mesh",
            "cloud.public-data-store",
            "container.privileged-workload",
        ],
    )
    .await;

    let rest_yaml = r#"
schema_version: "1.0"
id: tm-cloud-rest
name: Cloud rest
environment: production
elements:
  - id: rest-store
    type: data_store
    name: Private Bucket
    position: { x: 320, y: 120 }
  - id: rest-worker
    type: microservice
    name: Worker
    position: { x: 320, y: 240 }
    properties: { host_network: true }
flows: []
boundaries:
  - id: rest-vpc
    name: VPC
    position: { x: 200, y: 40 }
    size: { width: 420, height: 320 }
    member_ids: [rest-store, rest-worker]
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Cloud rest model",
        "cloud",
        rest_yaml,
        "cloud.unencrypted-data-store",
        &[
            "cloud.component-outside-zone",
            "cloud.public-data-store",
            "stride.disclosure-public-data-store",
        ],
    )
    .await;

    let host_yaml = r#"
schema_version: "1.0"
id: tm-cloud-hostnet
name: Cloud host-net
environment: production
elements:
  - id: host-store
    type: data_store
    name: Encrypted Bucket
    position: { x: 320, y: 120 }
    properties:
      encryption: { at_rest: true }
  - id: host-worker
    type: microservice
    name: Hostnet Worker
    position: { x: 320, y: 240 }
    properties: { host_network: true }
flows: []
boundaries:
  - id: host-vpc
    name: VPC
    position: { x: 200, y: 40 }
    size: { width: 420, height: 320 }
    member_ids: [host-store, host-worker]
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Container host-net model",
        "cloud",
        host_yaml,
        "container.host-network",
        &[
            "container.privileged-workload",
            "cloud.unencrypted-data-store",
        ],
    )
    .await;

    let mesh_yaml = r#"
schema_version: "1.0"
id: tm-mesh-e2e
name: Services kit
environment: production
elements:
  - id: mesh-client
    type: external_entity
    name: Client
    position: { x: 40, y: 140 }
  - id: mesh-gateway
    type: api_endpoint
    name: Gateway
    position: { x: 220, y: 140 }
    properties:
      internet_exposed: true
      authentication: { required: false }
  - id: mesh-orders
    type: microservice
    name: Orders
    position: { x: 420, y: 80 }
  - id: mesh-billing
    type: microservice
    name: Billing
    position: { x: 420, y: 200 }
flows:
  - id: mesh-in
    source_id: mesh-client
    target_id: mesh-gateway
    protocol: HTTPS
    authentication: { required: false }
    encryption: { enabled: true }
  - id: mesh-s2s
    source_id: mesh-orders
    target_id: mesh-billing
    protocol: gRPC
    authentication: { required: false }
boundaries:
  - id: mesh-zone
    name: Mesh
    position: { x: 180, y: 20 }
    size: { width: 420, height: 300 }
    member_ids: [mesh-gateway, mesh-orders, mesh-billing]
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Services model",
        "microservice",
        mesh_yaml,
        "stride.spoofing-unauthenticated-mesh",
        &[
            "web.missing-csrf-protection",
            "stride.disclosure-public-data-store",
        ],
    )
    .await;

    let web_yaml = r#"
schema_version: "1.0"
id: tm-web-authz
name: Web authz
environment: production
elements:
  - id: authz-api
    type: api_endpoint
    name: Orders API
    position: { x: 280, y: 140 }
    properties:
      internet_exposed: true
      authentication: { required: true }
      authorization: { required: false }
  - id: cookie-app
    type: application
    name: Portal
    position: { x: 280, y: 260 }
    properties:
      internet_exposed: true
      csrf_protection: false
      secure_cookies: false
flows: []
boundaries: []
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Web API model",
        "web-api",
        web_yaml,
        "api.missing-authorization",
        &[
            "microservice.missing-mtls",
            "cloud.public-data-store",
            "stride.spoofing-unauthenticated-mesh",
        ],
    )
    .await;

    let services_yaml = r#"
schema_version: "1.0"
id: tm-ms-mtls
name: Services mtls
environment: production
elements:
  - id: mtls-worker
    type: microservice
    name: Worker
    position: { x: 280, y: 140 }
    properties:
      mtls: false
flows: []
boundaries: []
"#;
    create_analyze_accept(
        &mut app,
        &token,
        project_id,
        "Services mtls model",
        "microservice",
        services_yaml,
        "microservice.missing-mtls",
        &["web.insecure-cookies", "web.missing-csrf-protection"],
    )
    .await;
}

#[tokio::test]
async fn analyze_without_wait_still_marks_run_succeeded() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Async analyze", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Async model", "environment": "production", "profile": "cloud"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=false"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let run_id = run["id"].as_str().unwrap();
    assert!(
        run["rule_pack_version"]
            .as_str()
            .unwrap_or("")
            .contains("cloud"),
        "{run}"
    );

    let mut final_status = run["status"].as_str().unwrap_or("").to_string();
    for _ in 0..40 {
        if final_status == "succeeded" || final_status == "failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (_, polled) = app
            .json(
                "GET",
                &format!("/api/v1/threat-models/{model_id}/analysis-runs"),
                None,
                Some(&token),
            )
            .await;
        final_status = polled
            .as_array()
            .into_iter()
            .flatten()
            .find(|row| row["id"] == run_id)
            .and_then(|row| row["status"].as_str())
            .unwrap_or("")
            .to_string();
    }
    assert_eq!(
        final_status, "succeeded",
        "analysis run must leave queued after job completes (run_id={run_id})"
    );
}

#[tokio::test]
async fn assets_and_data_objects_are_model_scoped_domain_inventory() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inventory", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Inventory model", "environment": "production", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({
                "name": "Payment ledger",
                "description": "Primary money movement store",
                "classification": "restricted"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    assert_eq!(asset["name"], "Payment ledger");
    assert_eq!(asset["classification"], "restricted");
    assert_eq!(asset["model_id"], model_id);

    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({
                "name": "Card PAN",
                "classification": "pci",
                "sensitivity": "critical"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    assert_eq!(data["name"], "Card PAN");
    assert_eq!(data["sensitivity"], "critical");

    let (status, empty_name) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "   "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty_name}");

    let (_, assets) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            None,
            Some(&token),
        )
        .await;
    let (_, data_objects) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(assets.as_array().unwrap().len(), 1, "{assets}");
    assert_eq!(data_objects.as_array().unwrap().len(), 1, "{data_objects}");

    // A canonical file replaces the model inventory, including with an empty list, so the
    // records created above are gone after the commit and must be recreated to link them.
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (_, assets_after_import) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            None,
            Some(&token),
        )
        .await;
    let (_, data_after_import) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        assets_after_import.as_array().unwrap().is_empty(),
        "{assets_after_import}"
    );
    assert!(
        data_after_import.as_array().unwrap().is_empty(),
        "{data_after_import}"
    );

    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({
                "name": "Payment ledger",
                "description": "Primary money movement store",
                "classification": "restricted"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({
                "name": "Card PAN",
                "classification": "pci",
                "sensitivity": "critical"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");

    let (_, arch) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            None,
            Some(&token),
        )
        .await;
    let element_id = arch["elements"].as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap();
    let asset_id = asset["id"].as_str().unwrap();
    let (status, linked) = app
        .json(
            "PATCH",
            &format!("/api/v1/assets/{asset_id}"),
            Some(json!({"element_ids": [element_id]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    let props: serde_json::Value =
        serde_json::from_str(linked["properties_json"].as_str().unwrap()).unwrap();
    assert_eq!(props["element_ids"], json!([element_id]));

    let (status, bad_link) = app
        .json(
            "PATCH",
            &format!("/api/v1/assets/{asset_id}"),
            Some(json!({"element_ids": ["missing-element"]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_link}");

    let data_id = data["id"].as_str().unwrap();
    let (status, data_linked) = app
        .json(
            "PATCH",
            &format!("/api/v1/data-objects/{data_id}"),
            Some(json!({"element_ids": [element_id]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{data_linked}");
    let data_props: serde_json::Value =
        serde_json::from_str(data_linked["properties_json"].as_str().unwrap()).unwrap();
    assert_eq!(data_props["element_ids"], json!([element_id]));

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/assets/{asset_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/data-objects/{data_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (_, assets_after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            None,
            Some(&token),
        )
        .await;
    let (_, data_after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        assets_after.as_array().unwrap().is_empty(),
        "{assets_after}"
    );
    assert!(data_after.as_array().unwrap().is_empty(), "{data_after}");
}

#[tokio::test]
async fn risk_treatment_and_control_verification_accept_notes() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Treat", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Treat model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let risk_id = risks.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, treated) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "mitigate",
                "notes": "Add gateway auth and ticket SEC-42"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treated}");
    assert_eq!(treated["status"], "treatment_planned");

    let (status, overridden) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": dread(5),
                "reason": "Edge WAF plus mTLS on service mesh"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{overridden}");
    assert_eq!(overridden["final_score"], 5, "{overridden}");
    assert_eq!(overridden["override_score"], 5, "{overridden}");
    assert_eq!(overridden["level"], "low", "{overridden}");
    assert_eq!(
        overridden["override_reason"],
        "Edge WAF plus mTLS on service mesh"
    );

    let (status, bad_strategy) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "wishful"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_strategy}");

    let (_, controls) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            None,
            Some(&token),
        )
        .await;
    let control_id = controls.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, failed) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "fail",
                "notes": "Auth still optional on /healthz admin path"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{failed}");
    assert_eq!(failed["status"], "failed");

    let (status, bad_result) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "maybe"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_result}");

    let (status, missing_evidence) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "pass",
                "notes": "Looks implemented"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_evidence}");
    assert!(
        missing_evidence["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("evidence"),
        "{missing_evidence}"
    );

    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Gateway auth config",
                "body": "{\"text\":\"Authentication required is set on the public API\"}",
                "related_type": "control",
                "related_id": control_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");

    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "pass",
                "notes": "Checked the linked config note"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");

    let (status, history) = app
        .json(
            "GET",
            &format!("/api/v1/controls/{control_id}/verifications"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let history = history.as_array().expect("verification history");
    assert!(
        history.len() >= 2,
        "expected fail then pass rows, got {history:?}"
    );
    assert_eq!(history.last().unwrap()["result"], "pass");
    assert_eq!(
        history.last().unwrap()["notes"],
        "Checked the linked config note"
    );

    let (_, remediations) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remediation"),
            None,
            Some(&token),
        )
        .await;
    let remediation_id = remediations.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/remediation/{remediation_id}"),
            Some(json!({
                "status": "in_progress",
                "assignee": "sec-eng",
                "due_at": "2026-10-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["status"], "in_progress");
    assert_eq!(patched["assignee"], "sec-eng");
    assert_eq!(patched["due_at"], "2026-10-01");

    let (status, cleared_due) = app
        .json(
            "PATCH",
            &format!("/api/v1/remediation/{remediation_id}"),
            Some(json!({"due_at": ""})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared_due}");
    assert!(cleared_due["due_at"].is_null(), "{cleared_due}");

    let (status, bad_status) = app
        .json(
            "PATCH",
            &format!("/api/v1/remediation/{remediation_id}"),
            Some(json!({"status": "shipped"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_status}");

    let (_, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    let threat_id_for_status = threats.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, threat_patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threats/{threat_id_for_status}"),
            Some(json!({"status": "mitigated"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat_patched}");
    assert_eq!(threat_patched["status"], "mitigated");

    let (status, bad_threat) = app
        .json(
            "PATCH",
            &format!("/api/v1/threats/{threat_id_for_status}"),
            Some(json!({"status": "archived"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_threat}");

    let (_, findings) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    let finding_id = findings.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, finding) = app
        .json(
            "PATCH",
            &format!("/api/v1/findings/{finding_id}"),
            Some(json!({"status": "in_progress"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{finding}");
    assert_eq!(finding["status"], "in_progress");

    let (status, bad_finding) = app
        .json(
            "PATCH",
            &format!("/api/v1/findings/{finding_id}"),
            Some(json!({"status": "triaged"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_finding}");

    let (_, catalog) = app
        .json("GET", "/api/v1/control-catalog", None, Some(&token))
        .await;
    let catalog_control = catalog.as_array().unwrap()[0]["control_id"]
        .as_str()
        .unwrap();
    let (_, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    let threat_id = threats.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, created_control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({
                "control_id": catalog_control,
                "threat_id": threat_id,
                "notes": "Manual compensating control from catalog"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created_control}");
    assert_eq!(created_control["control_id"], catalog_control);
    assert_eq!(created_control["status"], "not_implemented");

    let (status, extra_remediation) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/remediation"),
            Some(json!({
                "finding_id": finding_id,
                "title": "Follow-up: rotate edge credentials",
                "assignee": "platform"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{extra_remediation}");
    assert_eq!(
        extra_remediation["title"],
        "Follow-up: rotate edge credentials"
    );
    assert_eq!(extra_remediation["assignee"], "platform");
    assert_eq!(extra_remediation["status"], "open");
}

#[tokio::test]
async fn projects_and_threat_models_can_be_renamed() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Old Project", "description": "desc"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (status, renamed_project) = app
        .json(
            "PATCH",
            &format!("/api/v1/projects/{project_id}"),
            Some(json!({"name": "Renamed Project"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed_project}");
    assert_eq!(renamed_project["name"], "Renamed Project");

    let (status, bad_project) = app
        .json(
            "PATCH",
            &format!("/api/v1/projects/{project_id}"),
            Some(json!({"name": "   "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_project}");

    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Old Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, renamed_model) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"name": "Renamed Model"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed_model}");
    assert_eq!(renamed_model["name"], "Renamed Model");

    let (status, bad_model) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"name": ""})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_model}");
}

#[tokio::test]
async fn projects_and_threat_models_can_be_deleted() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Doomed Project", "description": "gone soon"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Doomed Model", "environment": "production", "profile": "web-api"}),
            ),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (_, keep_model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Keep Then Cascade", "environment": "production", "profile": "sdl"}),
            ),
            Some(&token),
        )
        .await;
    let keep_model_id = keep_model["id"].as_str().unwrap();

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, missing) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    let (status, models) = app
        .json(
            "GET",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{models}");
    assert_eq!(models.as_array().unwrap().len(), 1);
    assert_eq!(models[0]["id"], keep_model_id);

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/projects/{project_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, missing_project) = app
        .json(
            "GET",
            &format!("/api/v1/projects/{project_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_project}");

    let (status, missing_keep) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{keep_model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing_keep}");
}

#[tokio::test]
async fn reports_can_be_generated_as_html() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Report Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Report Model", "environment": "production", "profile": "web-api"}),
            ),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "html"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["format"], "html");
    let report = body["body"].as_str().unwrap();
    assert!(report.contains("<!DOCTYPE html>"), "{report}");
    assert!(report.contains("Executive Security Report"), "{report}");
    assert!(report.contains("Security Posture"), "{report}");
}

#[tokio::test]
async fn architecture_diagram_can_be_downloaded_as_svg_and_png() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Diagram Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Checkout API", "environment": "production"})),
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
                    {"id": "api", "type": "process", "name": "API Service", "position": {"x": 40, "y": 40}}
                ],
                "flows": [],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, headers, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diagram"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml")
    );
    let svg = String::from_utf8(bytes).unwrap();
    assert!(svg.contains("<svg"), "{svg}");
    assert!(svg.contains("API Service"), "{svg}");

    let (status, headers, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diagram?format=png"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");

    let (status, err) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diagram?format=gif"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
}

#[tokio::test]
async fn html_report_embeds_diagram_and_markdown_does_not() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Report Diagram", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Report Model", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, html) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "html"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let body = html["body"].as_str().unwrap();
    assert!(body.contains("<svg"), "{body}");

    let (status, md) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{md}");
    let body = md["body"].as_str().unwrap();
    assert!(!body.contains("<svg"), "{body}");
}

#[tokio::test]
async fn technical_report_includes_control_owner_catalog_and_evidence() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Report Controls", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Report Control Model", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "authentication-required"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control_id = created["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({
                "status": "implemented",
                "owner": "edge-team",
                "notes": "Okta on the public login"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Login screenshot",
                "body": "login screenshot from staging",
                "related_type": "control",
                "related_id": control_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "pass",
                "notes": "Checked the login screenshot"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");

    let (status, md) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{md}");
    let body = md["body"].as_str().unwrap();
    assert!(
        body.contains("authentication-required (verified)"),
        "{body}"
    );
    assert!(body.contains("owner=edge-team"), "{body}");
    assert!(body.contains("Okta on the public login"), "{body}");
    assert!(body.contains("Record the login challenge"), "{body}");
    assert!(body.contains("login screenshot from staging"), "{body}");
    assert!(body.contains("verification pass"), "{body}");
    assert!(body.contains("Checked the login screenshot"), "{body}");
    assert!(body.contains("## Candidates"), "{body}");
}

#[tokio::test]
async fn evidence_create_validates_kind_url_and_relation() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Evidence Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Evidence Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, bad_kind) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "magic",
                "title": "Nope",
                "body": "x"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_kind}");

    let (status, bad_url) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "url",
                "title": "Link",
                "url": "ftp://example.com/log"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_url}");

    let (status, ok) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "url",
                "title": "Design doc",
                "url": "https://example.com/threat-notes"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    assert_eq!(ok["kind"], "url");
    assert_eq!(ok["url"], "https://example.com/threat-notes");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["title"] == "Design doc"),
        "{listed}"
    );
}

#[tokio::test]
async fn evidence_file_can_be_uploaded_and_downloaded() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Upload Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Upload Model", "environment": "production", "profile": "web-api"}),
            ),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let payload = b"packet capture excerpt";
    let (status, created) = app
        .multipart(
            &format!("/api/v1/threat-models/{model_id}/evidence/upload"),
            Some(&token),
            &[("title", "PCAP note")],
            Some(("file", "capture.txt", payload)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["kind"], "file");
    assert!(created["storage_ref"].as_str().unwrap().contains(model_id));
    let evidence_id = created["id"].as_str().unwrap();

    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/evidence/{evidence_id}/content"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ctype = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        ctype.contains("text/plain") || ctype.contains("octet-stream"),
        "{ctype}"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), payload);
}

#[tokio::test]
async fn findings_and_remediation_inbox_are_org_scoped() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inbox Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Inbox Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (status, put_body) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "internet", "type": "external_entity", "name": "Internet", "position": {"x": 40, "y": 40}},
                    {
                        "id": "api",
                        "type": "process",
                        "name": "API",
                        "position": {"x": 220, "y": 40},
                        "properties": {
                            "internet_exposed": true,
                            "authentication": {"required": false}
                        }
                    }
                ],
                "flows": [
                    {
                        "id": "f1",
                        "source_id": "internet",
                        "target_id": "api",
                        "protocol": "https"
                    }
                ],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");
    let (status, analyze_body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyze_body}");
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let candidate_id = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["status"] == "candidate")
        .and_then(|c| c["id"].as_str())
        .expect("expected a candidate");
    let (status, accept_body) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accept_body}");

    let (status, inbox) = app
        .json("GET", "/api/v1/findings", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    let rows = inbox.as_array().unwrap();
    assert!(!rows.is_empty(), "{inbox}");
    assert_eq!(rows[0]["project_name"], "Inbox Project");
    assert_eq!(rows[0]["model_name"], "Inbox Model");
    assert!(rows[0]["open_remediation"].as_i64().unwrap() >= 1);

    let (status, rem) = app
        .json("GET", "/api/v1/remediation", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{rem}");
    assert!(!rem.as_array().unwrap().is_empty(), "{rem}");
    assert_eq!(rem[0]["model_name"], "Inbox Model");
}

#[tokio::test]
async fn candidates_inbox_lists_pending_org_rows() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, _) = app.json("GET", "/api/v1/candidates", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inbox Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Inbox Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, empty) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty.as_array().unwrap().len(), 0, "{empty}");

    let (status, put_body) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "internet", "type": "external_entity", "name": "Internet", "position": {"x": 40, "y": 40}},
                    {
                        "id": "api",
                        "type": "process",
                        "name": "API",
                        "position": {"x": 220, "y": 40},
                        "properties": {
                            "internet_exposed": true,
                            "authentication": {"required": false}
                        }
                    }
                ],
                "flows": [
                    {
                        "id": "f1",
                        "source_id": "internet",
                        "target_id": "api",
                        "protocol": "https"
                    }
                ],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");
    let (status, analyze_body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyze_body}");

    let (status, inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    let rows = inbox.as_array().unwrap();
    assert!(!rows.is_empty(), "{inbox}");
    for row in rows {
        assert_eq!(row["status"], "candidate", "{row}");
        assert!(row.get("evidence_json").is_none(), "{row}");
        assert!(row.get("explanation_json").is_none(), "{row}");
        assert_eq!(row["project_name"], "Inbox Project");
        assert_eq!(row["model_name"], "Inbox Model");
        assert!(!row["title"].as_str().unwrap().is_empty());
        assert!(!row["rule_id"].as_str().unwrap().is_empty());
        assert_eq!(row["model_id"], model_id);
        assert_eq!(row["project_id"], project_id);
        assert!(row["assignee"].is_null(), "{row}");
    }
    let candidate_id = rows[0]["id"].as_str().unwrap().to_string();

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/candidates/{candidate_id}"),
            Some(json!({"assignee": "Platform team"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");

    let (status, assigned) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{assigned}");
    let assigned_row = assigned
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == candidate_id)
        .expect("assigned candidate stays in the inbox");
    assert_eq!(assigned_row["assignee"], "Platform team", "{assigned_row}");

    let (status, filtered) = app
        .json(
            "GET",
            "/api/v1/candidates?assignee=Platform%20team",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    let filtered_rows = filtered.as_array().unwrap();
    assert!(
        filtered_rows.iter().any(|row| row["id"] == candidate_id),
        "{filtered}"
    );
    assert!(
        filtered_rows
            .iter()
            .all(|row| row["assignee"] == "Platform team"),
        "{filtered}"
    );
    let (status, other) = app
        .json(
            "GET",
            "/api/v1/candidates?assignee=other-team",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert!(other.as_array().unwrap().is_empty(), "{other}");

    let (status, accept_body) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accept_body}");

    let (status, after) = app
        .json("GET", "/api/v1/candidates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(
        after
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != candidate_id),
        "{after}"
    );

    let ts = threat_forge::ids::now();
    let hash = threat_forge::auth::hash_password("password123").unwrap();
    threat_forge::sql!(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind("org-other")
    .bind("Other Co")
    .bind("other-co")
    .bind(&ts)
    .bind(&ts)
    .execute(&app.pool)
    .await
    .unwrap();
    threat_forge::sql!(
        "INSERT INTO users (id, organization_id, email, display_name, password_hash, role_id, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'role-owner', 'active', ?, ?)",
    )
    .bind("user-other")
    .bind("org-other")
    .bind("other@example.com")
    .bind("Other Owner")
    .bind(&hash)
    .bind(&ts)
    .bind(&ts)
    .execute(&app.pool)
    .await
    .unwrap();
    let (status, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "other@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let other_token = login["token"].as_str().unwrap();
    let (status, other_inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(other_token))
        .await;
    assert_eq!(status, StatusCode::OK, "{other_inbox}");
    assert!(other_inbox.as_array().unwrap().is_empty(), "{other_inbox}");
}

#[tokio::test]
async fn threat_library_item_can_be_added_to_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Lib Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Lib Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-rate-limit"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    assert_eq!(threat["library_id"], "missing-rate-limit");
    assert_eq!(threat["title"], "Missing Rate Limiting");
    assert_eq!(threat["severity"], "medium");
    assert_eq!(threat["stride"], "denial-of-service");
    assert_eq!(threat["generated_by"], "library");
    assert_eq!(threat["status"], "open");
    let threat_id = threat["id"].as_str().unwrap();

    let (_, scenarios) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    let scenario = scenarios
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["threat_id"] == threat_id)
        .expect("scenario for library threat");
    assert!(scenario["title"]
        .as_str()
        .unwrap()
        .contains("Missing Rate Limiting"));

    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        risks
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["threat_id"] == threat_id),
        "{risks}"
    );

    let (status, missing) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "does-not-exist"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
}

#[tokio::test]
async fn threat_scenarios_can_be_patched() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Scenario Project", "description": null})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Scenario Model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (_, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-rate-limit"})),
            Some(&token),
        )
        .await;
    let threat_id = threat["id"].as_str().unwrap();
    let (_, scenarios) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    let scenario_id = scenarios
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["threat_id"] == threat_id)
        .unwrap()["id"]
        .as_str()
        .unwrap();

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/scenarios/{scenario_id}"),
            Some(json!({
                "title": "Rate-limit bypass scenario",
                "description": "Attacker floods unauthenticated login.",
                "actor": "external bot"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["title"], "Rate-limit bypass scenario");
    assert_eq!(
        patched["description"],
        "Attacker floods unauthenticated login."
    );
    assert_eq!(patched["actor"], "external bot");

    let (status, bad) = app
        .json(
            "PATCH",
            &format!("/api/v1/scenarios/{scenario_id}"),
            Some(json!({"title": "   "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
}

#[tokio::test]
async fn taxonomy_catalog_and_threat_mapping() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, taxonomy) = app
        .json("GET", "/api/v1/taxonomy", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{taxonomy}");
    let items = taxonomy.as_array().unwrap();
    assert!(items.len() >= 10, "{taxonomy}");
    assert!(
        items
            .iter()
            .any(|row| row["scheme"] == "CWE" && row["key"] == "CWE-306"),
        "{taxonomy}"
    );
    assert!(
        items
            .iter()
            .any(|row| row["scheme"] == "NIST" && row["key"] == "AC-3"),
        "{taxonomy}"
    );
    assert!(
        items
            .iter()
            .any(|row| row["scheme"] == "ISO" && row["key"] == "A.8.24"),
        "{taxonomy}"
    );

    let (status, custom) = app
        .json(
            "POST",
            "/api/v1/taxonomy",
            Some(json!({"key": "internal-threat", "name": "Internal Threat Pattern"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{custom}");
    assert_eq!(custom["scheme"], "Custom");
    assert_eq!(custom["key"], "internal-threat");

    let (status, filtered) = app
        .json("GET", "/api/v1/taxonomy?scheme=OWASP", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert!(
        filtered
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["scheme"] == "OWASP"),
        "{filtered}"
    );

    let (status, libraries) = app
        .json("GET", "/api/v1/libraries", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{libraries}");
    let csrf = libraries
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["library_id"] == "missing-csrf-protection")
        .expect("csrf library item");
    assert!(csrf["taxonomy"].as_array().unwrap().len() >= 2, "{csrf}");

    let privileged = libraries
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["library_id"] == "privileged-workload")
        .expect("privileged library item");
    assert_eq!(privileged["name"], "Privileged Workload", "{privileged}");

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Taxonomy Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Taxonomy Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-csrf-protection"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap();
    let mappings: Value = serde_json::from_str(threat["taxonomy_json"].as_str().unwrap()).unwrap();
    assert!(
        mappings
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["scheme"] == "CWE" && row["key"] == "CWE-352"),
        "{threat}"
    );

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threats/{threat_id}"),
            Some(json!({
                "taxonomy": [
                    {"scheme": "CWE", "key": "CWE-352"},
                    {"scheme": "OWASP", "key": "A04:2021"}
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    let updated: Value = serde_json::from_str(patched["taxonomy_json"].as_str().unwrap()).unwrap();
    assert_eq!(updated.as_array().unwrap().len(), 2, "{patched}");

    let (status, bad) = app
        .json(
            "PATCH",
            &format!("/api/v1/threats/{threat_id}"),
            Some(json!({
                "taxonomy": [{"scheme": "CWE", "key": "CWE-99999"}]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("invalid taxonomy"),
        "{bad}"
    );
}

#[tokio::test]
async fn global_search_finds_models_threats_and_library() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Searchable Checkout"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Checkout API Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (_, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-rate-limit"})),
            Some(&token),
        )
        .await;
    assert_eq!(threat["title"], "Missing Rate Limiting");

    let (status, found) = app
        .json("GET", "/api/v1/search?q=checkout", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let hits = found["hits"].as_array().unwrap();
    assert!(
        hits.iter()
            .any(|hit| hit["kind"] == "project" && hit["title"] == "Searchable Checkout"),
        "{found}"
    );
    assert!(
        hits.iter()
            .any(|hit| hit["kind"] == "threat_model" && hit["title"] == "Checkout API Model"),
        "{found}"
    );

    let (status, threat_hits) = app
        .json("GET", "/api/v1/search?q=rate%20limit", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{threat_hits}");
    assert!(
        threat_hits["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["kind"] == "threat" || hit["kind"] == "library"),
        "{threat_hits}"
    );

    let (status, short) = app
        .json("GET", "/api/v1/search?q=a", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{short}");
}

#[tokio::test]
async fn auth_password_reset_change_verify_and_logout_all() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, me) = app.json("GET", "/api/v1/auth/me", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["email_verified"], true, "{me}");

    let (status, issued) = app
        .json(
            "POST",
            "/api/v1/auth/password-reset/request",
            Some(json!({"email": "owner@example.com"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let reset_token = issued["token"].as_str().expect("local reset token");

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/password-reset/confirm",
            Some(json!({"token": reset_token, "new_password": "newpassword123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = app.json("GET", "/api/v1/auth/me", None, Some(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "newpassword123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let token = login["token"].as_str().unwrap().to_string();

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/change-password",
            Some(json!({
                "current_password": "newpassword123",
                "new_password": "anotherpass123"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, login2) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "anotherpass123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{login2}");
    let token = login2["token"].as_str().unwrap().to_string();

    // Invite an unverified user, then verify via local token.
    let (status, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "analyst@example.com",
                "password": "password123",
                "display_name": "Analyst",
                "role": "member"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invited}");
    assert!(invited["email_verified_at"].is_null(), "{invited}");

    let (status, analyst_login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "analyst@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyst_login}");
    let analyst_token = analyst_login["token"].as_str().unwrap().to_string();
    assert_eq!(analyst_login["user"]["email_verified"], false);

    let (status, verify_issued) = app
        .json(
            "POST",
            "/api/v1/auth/email-verification/request",
            None,
            Some(&analyst_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verify_issued}");
    let verify_token = verify_issued["token"].as_str().unwrap();

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/email-verification/confirm",
            Some(json!({"token": verify_token})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, me2) = app
        .json("GET", "/api/v1/auth/me", None, Some(&analyst_token))
        .await;
    assert_eq!(status, StatusCode::OK, "{me2}");
    assert_eq!(me2["email_verified"], true, "{me2}");

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/logout-all",
            None,
            Some(&analyst_token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = app
        .json("GET", "/api/v1/auth/me", None, Some(&analyst_token))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn organization_report_template_overrides_generation() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, listed) = app
        .json("GET", "/api/v1/report-templates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["kind"] == "technical" && row["source"] == "builtin"),
        "{listed}"
    );

    let custom = "# Custom Technical\n\nORG_OVERRIDE {{ model.name }}\n\n{{ threats }}\n";
    let (status, saved) = app
        .json(
            "PUT",
            "/api/v1/report-templates/technical/markdown",
            Some(json!({"name": "Org technical", "body": custom})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["name"], "Org technical");

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Report Template Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Override Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or_default();
    assert!(body.contains("ORG_OVERRIDE"), "{body}");
    assert!(body.contains("Override Model"), "{body}");

    let (status, _) = app
        .json(
            "DELETE",
            "/api/v1/report-templates/technical/markdown",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, report2) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report2}");
    assert!(
        !report2["body"]
            .as_str()
            .unwrap_or_default()
            .contains("ORG_OVERRIDE"),
        "{report2}"
    );
}

#[tokio::test]
async fn model_comments_and_activity_feed() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Activity Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Activity Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "Please review the auth boundary."})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let comment_id = created["id"].as_str().unwrap();
    assert_eq!(created["body"], "Please review the auth boundary.");

    let (status, bad) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "   "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, activity) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/activity"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let items = activity.as_array().unwrap();
    assert!(
        items.iter().any(
            |row| row["kind"] == "comment" && row["body"] == "Please review the auth boundary."
        ),
        "{activity}"
    );

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/comments/{comment_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(listed.as_array().unwrap().is_empty(), "{listed}");
}

#[tokio::test]
async fn retention_policy_purges_routine_but_keeps_critical_audit() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, policy) = app
        .json("GET", "/api/v1/retention-policy", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["audit_routine_days"], 365);

    let (status, updated) = app
        .json(
            "PUT",
            "/api/v1/retention-policy",
            Some(json!({
                "audit_routine_days": 30,
                "reports_days": 30,
                "jobs_days": 14,
                "analysis_runs_days": 30
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["jobs_days"], 14);

    // Seed an aged routine audit event and a critical one.
    let pool = app.pool.clone();
    let org: String = threat_forge::sql_scalar!("SELECT organization_id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let old = "2000-01-01T00:00:00Z";
    threat_forge::sql!(
        "INSERT INTO audit_events (id, organization_id, actor_id, resource_type, resource_id, action, ip, metadata_json, created_at)
         VALUES (?, ?, NULL, 'model_comment', 'c1', 'create', NULL, '{}', ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&org)
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    threat_forge::sql!(
        "INSERT INTO audit_events (id, organization_id, actor_id, resource_type, resource_id, action, ip, metadata_json, created_at)
         VALUES (?, ?, NULL, 'threat_model', 'm1', 'password_change', NULL, '{}', ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&org)
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();

    threat_forge::sql!(
        "INSERT INTO audit_events (id, organization_id, actor_id, resource_type, resource_id, action, ip, metadata_json, created_at)
         VALUES (?, ?, NULL, 'risk', 'r1', 'status', NULL, '{}', ?)",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&org)
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    for action in ["import", "import_commit", "attack_catalog_import"] {
        threat_forge::sql!(
            "INSERT INTO audit_events (id, organization_id, actor_id, resource_type, resource_id, action, ip, metadata_json, created_at)
             VALUES (?, ?, NULL, 'threat_model', 'm1', ?, NULL, '{}', ?)",
        )
        .bind(uuid::Uuid::now_v7().to_string())
        .bind(&org)
        .bind(action)
        .bind(old)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (status, purged) = app
        .json("POST", "/api/v1/retention-policy/purge", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{purged}");
    assert!(
        purged["deleted_audit_events"].as_u64().unwrap_or(0) >= 1,
        "{purged}"
    );

    let remaining_critical: i64 = threat_forge::sql_scalar!(
        "SELECT COUNT(*) FROM audit_events WHERE organization_id=? AND action='password_change' AND created_at=?",
    )
    .bind(&org)
    .bind(old)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_critical, 1);
    for action in ["status", "import", "import_commit", "attack_catalog_import"] {
        let kept: i64 = threat_forge::sql_scalar!(
            "SELECT COUNT(*) FROM audit_events WHERE organization_id=? AND action=? AND created_at=?",
        )
        .bind(&org)
        .bind(action)
        .bind(old)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(kept, 1, "expected to retain {action}");
    }

    let remaining_routine: i64 = threat_forge::sql_scalar!(
        "SELECT COUNT(*) FROM audit_events WHERE organization_id=? AND resource_type='model_comment' AND created_at=?",
    )
    .bind(&org)
    .bind(old)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_routine, 0);
}

#[tokio::test]
async fn control_packs_libraries_rule_publish_and_org_rename() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, packs) = app
        .json("GET", "/api/v1/control-packs", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{packs}");
    assert!(
        packs
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["pack_id"] == "core"),
        "{packs}"
    );

    let (status, lib) = app
        .json(
            "POST",
            "/api/v1/libraries",
            Some(json!({
                "library_id": "org-custom-threat",
                "name": "Org custom threat",
                "severity": "high",
                "stride": "spoofing",
                "taxonomy": [{"scheme": "STRIDE", "key": "spoofing"}]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{lib}");
    assert_eq!(lib["scope"], "organization");

    let (status, libraries) = app
        .json("GET", "/api/v1/libraries", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{libraries}");
    assert!(
        libraries
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["library_id"] == "org-custom-threat" && row["scope"] == "organization"),
        "{libraries}"
    );

    let yaml = r#"
id: org.sample-rule
version: 1.0.0
name: Sample org rule
scope:
  primary: application
match:
  element_types: [application]
conditions:
  all:
    - expr: element.internet_exposed == true
threat:
  severity: low
  stride: information-disclosure
evidence:
  template: "{{element.name}} exposed"
"#;
    let (status, draft) = app
        .json(
            "POST",
            "/api/v1/rule-versions",
            Some(json!({
                "pack_id": "core",
                "rule_id": "org.sample-rule",
                "version": "1.0.0",
                "name": "Sample org rule",
                "yaml_text": yaml
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    assert_eq!(draft["status"], "draft");
    let rule_id = draft["id"].as_str().unwrap();

    let (status, published) = app
        .json(
            "POST",
            &format!("/api/v1/rule-versions/{rule_id}/publish"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(published["status"], "published");

    let (status, org) = app
        .json(
            "PATCH",
            "/api/v1/organization",
            Some(json!({"name": "Renamed Org"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{org}");
    assert_eq!(org["name"], "Renamed Org");
}

#[tokio::test]
async fn published_org_rule_is_merged_into_analyze() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Org Rule Project"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{project}");
    let project_id = project["id"].as_str().unwrap();

    let (status, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Org Rule Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{model}");
    let model_id = model["id"].as_str().unwrap();

    let arch = json!({
        "elements": [{
            "id": "app-1",
            "type": "application",
            "name": "Portal",
            "properties": {"internet_exposed": true}
        }],
        "flows": [],
        "trust_boundaries": [],
        "relationships": []
    });
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(arch),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let yaml = r#"
id: org.unique-marker-rule
version: 1.0.0
name: Unique marker rule
scope:
  primary: application
match:
  element_types: [application]
conditions:
  all:
    - expr: element.internet_exposed == true
threat:
  severity: high
  stride: information-disclosure
evidence:
  template: "ORG_MARKER {{element.name}}"
"#;
    let (status, draft) = app
        .json(
            "POST",
            "/api/v1/rule-versions",
            Some(json!({
                "pack_id": "core",
                "rule_id": "org.unique-marker-rule",
                "version": "1.0.0",
                "name": "Unique marker rule",
                "yaml_text": yaml
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let rule_row_id = draft["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/rule-versions/{rule_row_id}/publish"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");

    let (status, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    assert!(
        candidates
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rule_id"] == "org.unique-marker-rule"),
        "{candidates}"
    );
}

#[tokio::test]
async fn security_headers_include_csp() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/health")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

#[tokio::test]
async fn org_default_risk_model_drives_override_and_analysis_version() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, created) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Compact DREAD",
                "version": "1.0.0",
                "definition": {
                    "factors": ["damage", "reproducibility", "exploitability", "affected_users", "discoverability"],
                    "bands": [
                        {"max": 5, "level": "low"},
                        {"max": 12, "level": "critical"}
                    ]
                },
                "is_default": true
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["is_default"], true);

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Risk Model Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Risk Model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["risk_model_version"], "Compact DREAD@1.0.0", "{run}");

    let (_, cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let risk_id = risks.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, overridden) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": dread(6),
                "reason": "Validated residual risk under compact matrix"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{overridden}");
    assert_eq!(overridden["final_score"], 6, "{overridden}");
    assert_eq!(overridden["override_score"], 6, "{overridden}");
    // The band comes from the model's own ladder, so a compact model still reads critical.
    assert_eq!(overridden["level"], "critical", "{overridden}");

    // A value outside the factor range is rejected instead of being silently clamped to the top.
    let (status, outside) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": dread_out_of_range(),
                "reason": "Factor range check against org default model"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{outside}");
}

#[tokio::test]
async fn risk_acceptance_needs_a_reason_and_the_override_authority() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Acceptance Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Acceptance model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let risk_id = risks.as_array().unwrap()[0]["id"].as_str().unwrap();
    // A rule-derived risk starts from the candidate's severity: a `high` candidate arrives at the
    // top of the DREAD ladder, and the analyst reviews it from there.
    assert_eq!(risks.as_array().unwrap()[0]["level"], "critical", "{risks}");

    // Accepting is a risk decision, so it needs a justification on either path that records it.
    let (status, bare) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "accept"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bare}");
    let (status, bare_status) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "accepted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bare_status}");

    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Accepted for the pilot; reviewed quarterly",
                "accept_expires_at": "2026-12-31"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["status"], "accepted", "{accepted}");

    let (_, treatments) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{risk_id}/treatments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(
        treatments.as_array().unwrap().last().unwrap()["accept_expires_at"],
        "2026-12-31",
        "{treatments}"
    );
}

#[tokio::test]
async fn expired_acceptance_returns_to_the_risks_inbox_and_blocks_release() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired acceptance").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Accepted with a past review date", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();

    // A still-current acceptance stays out of the inbox: accepted is closed work until the review
    // date passes.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Still inside the review window",
                "accept_expires_at": "2099-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != risk_id),
        "unexpired acceptance must not appear in the inbox: {inbox}"
    );
    let (_, dash_current) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(
        dash_current["open_risks"], 0,
        "unexpired acceptance must not count in dashboard open_risks: {dash_current}"
    );

    // Once the review date is in the past, the gate and the inbox both treat it as open work.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Review window has passed",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == risk_id && row["status"] == "accepted"),
        "expired acceptance must return to the inbox: {inbox}"
    );
    let (status, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    assert!(
        gate["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["code"] == "expired_acceptance" && b["subject_id"] == risk_id),
        "expired acceptance must block release: {gate}"
    );

    // Projects work hint reads dashboard open_risks; it must count the same expired row.
    let (_, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(
        dash["open_risks"], 1,
        "expired acceptance must count in dashboard open_risks: {dash}"
    );
}

#[tokio::test]
async fn renewed_acceptance_without_review_date_clears_the_old_expiry() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Renewed acceptance").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Renewed after review", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap().to_string();

    let listed = |inbox: &Value| {
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == risk_id.as_str())
    };
    let blocked = |gate: &Value| {
        gate["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["code"] == "expired_acceptance")
    };

    // An acceptance whose review date has passed is open work on every surface.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Accepted until the pilot review",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(listed(&inbox), "expired acceptance must be listed: {inbox}");

    // Reviewing it again and accepting with no review date means it never expires: the date
    // belongs to the latest acceptance decision, not to an earlier one.
    let (status, renewed) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Reviewed again; accepted with no end date"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        !listed(&inbox),
        "renewed acceptance without a review date must leave the inbox: {inbox}"
    );
    let (_, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(
        dash["open_risks"], 0,
        "renewed acceptance without a review date must not count as open work: {dash}"
    );
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        !blocked(&gate),
        "renewed acceptance must not block release: {gate}"
    );

    // A later acceptance that records a new past review date is expired again.
    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({
                "status": "accepted",
                "notes": "Accepted until a date that has passed",
                "accept_expires_at": "2020-06-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        listed(&inbox),
        "a new past review date must return to the inbox: {inbox}"
    );

    // The status path renews the same way the treat path does.
    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "accepted", "notes": "Reviewed; no end date"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        !listed(&inbox),
        "status-path renewal without a review date must leave the inbox: {inbox}"
    );
    let (_, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(dash["open_risks"], 0, "{dash}");
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(!blocked(&gate), "{gate}");
}

#[tokio::test]
async fn export_import_and_snapshot_restore_keep_the_acceptance_review_date() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired acceptance export").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Accepted with a past review date", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap().to_string();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Review window has passed",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let gate_blocked = |gate: &Value| {
        gate["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["code"] == "expired_acceptance")
    };
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(
        gate["allowed"], false,
        "source model must be blocked: {gate}"
    );

    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "expired acceptance"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap().to_string();

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains("accept_expires_at:"),
        "export must carry the acceptance review date: {yaml}"
    );
    assert!(
        yaml.contains("2020-01-01"),
        "export must carry the acceptance review date: {yaml}"
    );

    // Copy the export into a fresh model.
    let copy_id = seed_project_model(&app, &token, "Expired acceptance copy").await;
    let (status, committed) = app.import_and_commit(&token, &copy_id, &yaml).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{copy_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let copied_risk = risks.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, treatments) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{copied_risk}/treatments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(
        treatments.as_array().unwrap().last().unwrap()["accept_expires_at"],
        "2020-01-01",
        "import must write the acceptance review date back: {treatments}"
    );
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == copied_risk.as_str()),
        "copied expired acceptance must stay in the Risks inbox: {inbox}"
    );
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{copy_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        gate_blocked(&gate) && gate["allowed"] == false,
        "copied expired acceptance must block release: {gate}"
    );

    // Snapshot restore shares the import path: renew the acceptance, then roll back.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "accept", "notes": "Reviewed; no end date"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(!gate_blocked(&gate), "{gate}");
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (_, treatments) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{risk_id}/treatments"),
            None,
            Some(&token),
        )
        .await;
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        gate_blocked(&gate) && gate["allowed"] == false,
        "restored snapshot must bring back the expired acceptance: {gate} {treatments}"
    );
    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == risk_id.as_str()),
        "restored expired acceptance must return to the inbox: {inbox}"
    );

    // A renewal without a review date is the latest decision; copying it must not revive the
    // earlier expiry that sits before it in the treatment history.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "accept", "notes": "Reviewed; no end date"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=json"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let exported = String::from_utf8(bytes).unwrap();
    let renewed_copy = seed_project_model(&app, &token, "Renewed acceptance copy").await;
    let (status, committed) = app
        .import_and_commit(&token, &renewed_copy, &exported)
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{renewed_copy}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        !gate_blocked(&gate) && gate["allowed"] == true,
        "copied renewal without a review date must stay unexpired: {gate}"
    );
}

#[tokio::test]
async fn technical_report_marks_expired_acceptance_status() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired acceptance technical").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Accepted with a past review date", "breakdown": dread(12)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Review window has passed",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(
        body.contains("Accepted with a past review date")
            && body.contains("status=accepted (expired 2020-01-01)"),
        "technical report must mark the expired acceptance: {body}"
    );
}

#[tokio::test]
async fn executive_report_agrees_with_a_gate_blocked_by_an_expired_acceptance() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired acceptance report").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Accepted with a past review date", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Review window has passed",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(gate["allowed"], false, "{gate}");
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("").to_string();
    println!("GATE: {gate}");
    println!("REPORT:\n{body}");
    assert!(
        !body.contains("Acceptable pending remaining treatments"),
        "executive report must not call a blocked model acceptable: {body}"
    );
    assert!(
        !body.contains("0 open high/critical"),
        "executive report must count the expired accepted high risk as open: {body}"
    );
}

#[tokio::test]
async fn revision_compare_reports_architecture_rename_and_add() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Compare Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Compare model", "environment": "production"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "api", "type": "process", "name": "API", "position": {"x": 80, "y": 80}},
                    {"id": "client", "type": "external_entity", "name": "Client", "position": {"x": 40, "y": 200}}
                ],
                "flows": [
                    {"id": "f1", "source_id": "client", "target_id": "api", "protocol": "HTTPS"}
                ],
                "boundaries": [
                    {"id": "zone", "name": "App Zone", "position": {"x": 20, "y": 20}, "size": {"width": 400, "height": 300}}
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "api", "type": "process", "name": "API Gateway", "position": {"x": 80, "y": 80}},
                    {"id": "client", "type": "external_entity", "name": "Client", "position": {"x": 40, "y": 200}},
                    {"id": "db", "type": "data_store", "name": "Database", "position": {"x": 320, "y": 80}}
                ],
                "flows": [
                    {"id": "f1", "source_id": "client", "target_id": "api", "protocol": "HTTPS"},
                    {"id": "f2", "source_id": "api", "target_id": "db", "protocol": "SQL"}
                ],
                "boundaries": [
                    {"id": "zone", "name": "Trusted Zone", "position": {"x": 20, "y": 20}, "size": {"width": 400, "height": 300}}
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, revs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/revisions"),
            None,
            Some(&token),
        )
        .await;
    let revs = revs.as_array().unwrap();
    assert!(revs.len() >= 2, "{revs:?}");
    // Revisions are newest-first.
    let to = revs[0]["id"].as_str().unwrap();
    let from = revs[1]["id"].as_str().unwrap();

    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    assert_eq!(diff["scope"], "architecture");
    assert!(diff["note"].as_str().unwrap().contains("CanonicalModel"));

    let added = diff["elements"]["added"].as_array().unwrap();
    assert!(
        added.iter().any(|e| e["id"] == "db"),
        "expected added db: {added:?}"
    );
    let changed = diff["elements"]["changed"].as_array().unwrap();
    let api_change = changed
        .iter()
        .find(|e| e["id"] == "api")
        .expect("api rename");
    assert!(
        api_change["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "name"),
        "{api_change}"
    );
    let flow_added = diff["flows"]["added"].as_array().unwrap();
    assert!(flow_added.iter().any(|f| f["id"] == "f2"), "{flow_added:?}");
    let boundary_changed = diff["boundaries"]["changed"].as_array().unwrap();
    assert!(
        boundary_changed
            .iter()
            .any(|b| b["id"] == "zone"
                && b["fields"].as_array().unwrap().iter().any(|f| f == "name")),
        "{boundary_changed:?}"
    );
    assert!(diff["added_elements"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == "db"));
}

#[tokio::test]
async fn project_library_scoped_to_own_project_and_templates_apply() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (_, project_a) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Lib Project A"})),
            Some(&token),
        )
        .await;
    let project_a_id = project_a["id"].as_str().unwrap();
    let (_, project_b) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Lib Project B"})),
            Some(&token),
        )
        .await;
    let project_b_id = project_b["id"].as_str().unwrap();

    let (status, created) = app
        .json(
            "POST",
            "/api/v1/libraries",
            Some(json!({
                "library_id": "proj-a-only",
                "name": "Project A secret threat",
                "severity": "high",
                "stride": "spoofing",
                "taxonomy": [{"scheme":"STRIDE","key":"spoofing"}],
                "project_id": project_a_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["scope"], "project");

    let (status, for_a) = app
        .json(
            "GET",
            &format!("/api/v1/libraries?project_id={project_a_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{for_a}");
    assert!(
        for_a
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["library_id"] == "proj-a-only"),
        "{for_a}"
    );

    let (status, for_b) = app
        .json(
            "GET",
            &format!("/api/v1/libraries?project_id={project_b_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{for_b}");
    assert!(
        !for_b
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["library_id"] == "proj-a-only"),
        "project A library must not appear for project B: {for_b}"
    );

    let (_, model_b) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_b_id}/threat-models"),
            Some(json!({"name": "Model B"})),
            Some(&token),
        )
        .await;
    let model_b_id = model_b["id"].as_str().unwrap();
    let (status, denied) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_b_id}/threats"),
            Some(json!({"library_id": "proj-a-only"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");

    let (status, templates) = app
        .json("GET", "/api/v1/templates", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{templates}");
    let templates = templates.as_array().unwrap();
    assert!(!templates.is_empty(), "{templates:?}");
    let template_id = templates[0]["id"].as_str().unwrap();

    let (status, applied) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_b_id}/apply-template"),
            Some(json!({"template_id": template_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert!(
        !applied["elements"].as_array().unwrap().is_empty()
            || !applied["flows"].as_array().unwrap().is_empty()
            || !applied["boundaries"].as_array().unwrap().is_empty(),
        "{applied}"
    );
}

#[tokio::test]
async fn analyze_wait_false_returns_queued_then_succeeds() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Async Analyze"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Async model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=false"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert!(
        matches!(run["status"].as_str(), Some("queued") | Some("running")),
        "expected queued/running, got {run}"
    );
    let job_id = run["job_id"].as_str().expect("job_id");
    let run_id = run["id"].as_str().unwrap();

    let mut final_status = String::new();
    for _ in 0..100 {
        let (status, job) = app
            .json("GET", &format!("/api/v1/jobs/{job_id}"), None, Some(&token))
            .await;
        assert_eq!(status, StatusCode::OK, "{job}");
        let st = job["status"].as_str().unwrap_or("").to_string();
        if matches!(st.as_str(), "succeeded" | "failed" | "canceled") {
            final_status = st;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(final_status, "succeeded", "job did not succeed in time");

    let (status, done) = app
        .json(
            "GET",
            &format!("/api/v1/analysis-runs/{run_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["status"], "succeeded", "{done}");
}

#[tokio::test]
async fn rule_simulate_is_read_only_and_rejects_bad_yaml() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Simulate Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Simulate model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (_, before) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let before_count = before.as_array().map(|a| a.len()).unwrap_or(0);

    let rule_yaml = include_str!("../rules/example-api-missing-authentication.yaml");
    let (status, sim) = app
        .json(
            "POST",
            "/api/v1/rules/simulate",
            Some(json!({"model_id": model_id, "yaml_text": rule_yaml})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sim}");
    assert_eq!(sim["read_only"], true);
    assert!(sim["hit_count"].as_u64().unwrap() > 0, "{sim}");

    let (_, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(
        after.as_array().map(|a| a.len()).unwrap_or(0),
        before_count,
        "simulate must not create candidates"
    );

    let (status, bad) = app
        .json(
            "POST",
            "/api/v1/rules/simulate",
            Some(json!({"model_id": model_id, "yaml_text": "not: [valid: yaml"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
}

#[tokio::test]
async fn revision_compare_includes_threats_after_accept() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Domain Compare"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Domain model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (_, revs_before) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/revisions"),
            None,
            Some(&token),
        )
        .await;
    let from_id = revs_before.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (_, cands) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    let threat_id = threats.as_array().unwrap()[0]["id"].as_str().unwrap();

    let (_, revs_after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/revisions"),
            None,
            Some(&token),
        )
        .await;
    let to_id = revs_after.as_array().unwrap()[0]["id"].as_str().unwrap();
    assert_ne!(from_id, to_id);
    assert!(
        revs_after
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["summary"] == "candidate review"),
        "{revs_after}"
    );

    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from_id}&to={to_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    assert_eq!(diff["scope"], "architecture+domain", "{diff}");
    let added = diff["threats"]["added"].as_array().unwrap();
    assert!(
        added.iter().any(|t| t["id"] == threat_id),
        "expected threat {threat_id} in added: {added:?}"
    );

    let (_, controls) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            None,
            Some(&token),
        )
        .await;
    let control_impl_id = controls.as_array().unwrap()[0]["id"].as_str().unwrap();
    let added_controls = diff["controls"]["added"].as_array().unwrap();
    assert!(
        added_controls
            .iter()
            .any(|row| row["id"] == control_impl_id),
        "expected control {control_impl_id} in added: {added_controls:?}"
    );
    assert!(
        diff["note"].as_str().unwrap_or("").contains("controls"),
        "{diff}"
    );
}

async fn seed_project_model(app: &TestApp, token: &str, name: &str) -> String {
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": name})),
            Some(token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": name, "profile": "sdl"})),
            Some(token),
        )
        .await;
    model["id"].as_str().unwrap().to_string()
}

fn stamp_architecture() -> Value {
    json!({
        "elements": [
            {"id": "internet", "type": "external_entity", "name": "Internet", "position": {"x": 48, "y": 140}},
            {"id": "api", "type": "process", "name": "API", "position": {"x": 280, "y": 140}, "properties": {"internet_exposed": true}}
        ],
        "flows": [
            {
                "id": "flow-1",
                "source_id": "internet",
                "target_id": "api",
                "protocol": "HTTPS"
            }
        ],
        "boundaries": []
    })
}

async fn list_runs(app: &TestApp, token: &str, model_id: &str) -> Vec<Value> {
    let (status, runs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/analysis-runs"),
            None,
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{runs}");
    runs.as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn analysis_policy_defaults_off_and_save_can_enqueue() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Policy save").await;

    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["analysis_policy"]["on_save"], false, "{model}");
    assert_eq!(model["analysis_policy"]["on_publish"], false, "{model}");
    assert!(
        model["analysis_policy"]["schedule_hours"].is_null(),
        "{model}"
    );

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(list_runs(&app, &token, &model_id).await.is_empty());

    let (status, policy) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": true, "on_publish": false, "schedule_hours": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["on_save"], true, "{policy}");

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs = list_runs(&app, &token, &model_id).await;
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0]["trigger"], "save", "{runs:?}");

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs_after = list_runs(&app, &token, &model_id).await;
    let active_saves = runs_after
        .iter()
        .filter(|run| {
            run["trigger"] == "save"
                && matches!(run["status"].as_str(), Some("queued") | Some("running"))
        })
        .count();
    assert!(
        active_saves <= 1,
        "dedup should keep a single claimable save run: {runs_after:?}"
    );

    let (status, unauth) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": false, "on_publish": false, "schedule_hours": null})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unauth}");

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        spec.to_string()
            .contains("/api/v1/threat-models/{id}/analysis-policy"),
        "{spec}"
    );
}

#[tokio::test]
async fn analysis_policy_on_publish_and_schedule_hours() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Policy publish").await;

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": false, "on_publish": true, "schedule_hours": 24})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    for next in ["in_review", "approved"] {
        let (status, _) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/transition"),
                Some(json!({"status": next})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert!(
        list_runs(&app, &token, &model_id)
            .await
            .iter()
            .all(|run| run["trigger"] != "publish"),
        "publish trigger must wait for published"
    );

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs = list_runs(&app, &token, &model_id).await;
    assert!(
        runs.iter().any(|run| run["trigger"] == "publish"),
        "{runs:?}"
    );
    let scheduled = runs
        .iter()
        .find(|run| run["trigger"] == "scheduled")
        .unwrap_or_else(|| panic!("missing scheduled run: {runs:?}"));
    let job_id = scheduled["job_id"].as_str().expect("scheduled job_id");
    let (status, job) = app
        .json("GET", &format!("/api/v1/jobs/{job_id}"), None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    let available = chrono::DateTime::parse_from_rfc3339(job["available_at"].as_str().unwrap())
        .unwrap()
        .with_timezone(&chrono::Utc);
    let ahead = available - chrono::Utc::now();
    assert!(
        ahead > chrono::Duration::hours(23) && ahead < chrono::Duration::hours(25),
        "available_at should be ~24h ahead, got {available}"
    );

    let (status, bad) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": false, "on_publish": false, "schedule_hours": 0})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
}

#[tokio::test]
async fn import_creates_a_reviewable_draft_until_commit() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import draft").await;
    let example = include_str!("../examples/example-threat-model.yaml");

    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": example })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["status"], "draft", "{draft}");
    assert_eq!(draft["can_commit"], true, "{draft}");
    assert!(
        draft["diff"]["elements"]["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == "api"),
        "{draft}"
    );

    let (status, arch) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{arch}");
    assert!(
        arch["elements"].as_array().unwrap().is_empty(),
        "parser must not mutate architecture before commit: {arch}"
    );

    let (status, loaded) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/import-draft"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{loaded}");
    assert_eq!(loaded["id"], draft["id"]);

    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert!(
        committed["elements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|el| el["id"] == "api"),
        "{committed}"
    );

    let (status, missing) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/import-draft"),
            None,
            Some(&token),
        )
        .await;
    // A model with nothing staged answers with a null body rather than a 404, so
    // the workspace's per-load probe is not an error.
    assert_eq!(status, StatusCode::OK, "{missing}");
    assert!(
        missing.is_null(),
        "committed draft must report as absent: {missing}"
    );

    let (status, unauth) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": example })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unauth}");

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(spec_text.contains("/api/v1/threat-models/{id}/import-draft"));
    assert!(spec_text.contains("/api/v1/threat-models/{id}/import-draft/commit"));
    assert!(
        spec["paths"]["/api/v1/threat-models/{id}/import-draft"]["delete"].is_object(),
        "{spec_text}"
    );
}

#[tokio::test]
async fn markdown_and_html_import_create_reviewable_drafts_and_pdf_is_deferred() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Wrapped import").await;
    let example = include_str!("../examples/example-threat-model.yaml");
    let markdown = format!("# Notes\n\n```yaml\n{example}```\n");

    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": markdown })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["format"], "markdown", "{draft}");
    assert_eq!(draft["can_commit"], true, "{draft}");
    assert!(
        draft["diff"]["elements"]["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == "api"),
        "{draft}"
    );

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/threat-models/{model_id}/import-draft"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let html = format!("<html><body><pre>{example}</pre></body></html>");
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": html })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["format"], "html", "{draft}");
    assert_eq!(draft["can_commit"], true, "{draft}");

    let (status, pdf) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": "%PDF-1.7\n1 0 obj" })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{pdf}");
    assert!(pdf.to_string().to_lowercase().contains("deferred"), "{pdf}");
}

#[tokio::test]
async fn markdown_and_html_export_reimport_and_pdf_export_is_deferred() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export source").await;
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, &model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, headers, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=markdown"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/markdown")
    );
    let markdown = String::from_utf8(bytes).unwrap();
    assert!(markdown.contains("```yaml"), "{markdown}");
    assert!(
        markdown.contains("id: api") || markdown.contains("id: \"api\""),
        "{markdown}"
    );

    let target_id = seed_project_model(&app, &token, "Export target").await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target_id}/import"),
            Some(json!({ "content": markdown })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["format"], "markdown", "{draft}");
    assert_eq!(draft["can_commit"], true, "{draft}");

    let (status, headers, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=html"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/html")
    );
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains("<pre>"), "{html}");
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target_id}/import"),
            Some(json!({ "content": html })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["format"], "html", "{draft}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=pdf"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = String::from_utf8(bytes).unwrap();
    assert!(body.to_lowercase().contains("deferred"), "{body}");
}

#[tokio::test]
async fn import_draft_with_errors_cannot_commit_and_discard_drops_it() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import errors").await;
    let broken = r#"
schema_version: "1.0"
id: broken
name: Broken
elements: []
flows:
  - id: dangling
    source_id: missing-src
    target_id: missing-tgt
    protocol: HTTPS
boundaries: []
"#;

    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import"),
            Some(json!({ "content": broken })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["can_commit"], false, "{draft}");
    assert!(
        draft["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["level"] == "error"),
        "{draft}"
    );

    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/threat-models/{model_id}/import-draft"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, arch) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{arch}");
    assert!(arch["elements"].as_array().unwrap().is_empty(), "{arch}");
}

#[tokio::test]
async fn attack_catalog_is_seeded_and_requires_auth() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (status, unauth) = app.json("GET", "/api/v1/attack-catalog", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unauth}");
    let (status, cat) = app
        .json("GET", "/api/v1/attack-catalog", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{cat}");
    assert_eq!(cat["domain"], "enterprise-attack");
    assert!(cat["tactic_count"].as_i64().unwrap() >= 1, "{cat}");
    assert!(cat["technique_count"].as_i64().unwrap() >= 1, "{cat}");
    let (status, taxonomy) = app
        .json(
            "GET",
            "/api/v1/taxonomy?scheme=ATT%26CK",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        taxonomy
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == "T1190"),
        "{taxonomy}"
    );
}

#[tokio::test]
async fn attack_catalog_upload_replaces_version_and_rejects_non_admin() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "view-attack@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert!(invited["id"].as_str().is_some(), "{invited}");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "view-attack@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer_token = login["token"].as_str().unwrap();
    let stix: Value = serde_json::from_str(include_str!("fixtures/attack-stix-min.json")).unwrap();
    let (status, forbidden) = app
        .json(
            "POST",
            "/api/v1/attack-catalog",
            Some(stix.clone()),
            Some(viewer_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{forbidden}");

    let (status, body) = app
        .json("POST", "/api/v1/attack-catalog", Some(stix), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["spec_version"], "16.1");
    assert_eq!(body["source"], "upload");

    let (status, empty) = app
        .json(
            "POST",
            "/api/v1/attack-catalog",
            Some(json!({"type": "bundle", "objects": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty}");
}

fn taxonomy_has_attack(row: &Value, key: &str) -> bool {
    let raw = row
        .get("taxonomy_json")
        .cloned()
        .or_else(|| row.get("taxonomy").cloned())
        .unwrap_or(json!([]));
    let items = if let Some(text) = raw.as_str() {
        serde_json::from_str::<Value>(text).unwrap_or(json!([]))
    } else {
        raw
    };
    items.as_array().is_some_and(|rows| {
        rows.iter()
            .any(|item| item["scheme"] == "ATT&CK" && item["key"] == key)
    })
}

#[tokio::test]
async fn analyze_attaches_attack_taxonomy_to_candidates() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Attack map", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(
                json!({"name": "Attack model", "environment": "production", "profile": "web-api"}),
            ),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let rows = candidates.as_array().unwrap();
    assert!(
        rows.iter().any(|row| {
            row["library_id"] == "missing-authentication" && taxonomy_has_attack(row, "T1190")
        }),
        "{candidates}"
    );
    assert!(
        rows.iter().all(|row| {
            row["rule_id"] != "stride.spoofing-unauthenticated-mesh"
                || !taxonomy_has_attack(row, "T1190")
        }),
        "{candidates}"
    );
}

#[tokio::test]
async fn attack_coverage_flips_to_threat_and_omits_suppressed() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Coverage", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Coverage model", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, unauth) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/attack-coverage"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{unauth}");
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, coverage) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/attack-coverage"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let t1190 = coverage["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|tactic| tactic["techniques"].as_array().unwrap())
        .find(|row| row["key"] == "T1190")
        .cloned()
        .expect("T1190 row");
    assert_eq!(t1190["status"], "candidate", "{t1190}");
    let accept_id = t1190["candidate_ids"][0].as_str().unwrap().to_string();

    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let other = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] != accept_id && row["status"] == "candidate")
        .expect("another candidate")
        .clone();
    let other_id = other["id"].as_str().unwrap();
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({"reason": "public app is T1190"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    let (status, suppressed) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{other_id}/suppress"),
            Some(json!({"reason": "out of scope for this release"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{suppressed}");

    let (status, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/attack-coverage"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let t1190_after = after["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|tactic| tactic["techniques"].as_array().unwrap())
        .find(|row| row["key"] == "T1190")
        .cloned()
        .expect("T1190 after");
    assert_eq!(t1190_after["status"], "threat", "{t1190_after}");
    let all_candidate_ids: Vec<&str> = after["tactics"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|tactic| tactic["techniques"].as_array().unwrap())
        .flat_map(|row| {
            row["candidate_ids"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|id| id.as_str())
        })
        .collect();
    assert!(
        !all_candidate_ids.contains(&other_id),
        "{all_candidate_ids:?}"
    );

    let (status, navigator) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/attack-navigator"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{navigator}");
    assert!(
        navigator["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["techniqueID"] == "T1190" && row["score"] == 2),
        "{navigator}"
    );

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(spec_text.contains("/api/v1/attack-catalog"), "{spec_text}");
    assert!(
        spec_text.contains("/api/v1/threat-models/{id}/attack-coverage"),
        "{spec_text}"
    );
    assert!(
        spec_text.contains("/api/v1/threat-models/{id}/attack-navigator"),
        "{spec_text}"
    );
}

#[tokio::test]
async fn sarif_import_creates_findings_and_evidence_without_threats() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "SARIF", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Scanner findings", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "sarif-view@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(invited["email"], "sarif-view@example.com");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "sarif-view@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer = login["token"].as_str().unwrap();

    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(viewer),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, bad) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": "[]" })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["imported"], 1, "{body}");
    assert_eq!(body["skipped"], 0, "{body}");
    assert_eq!(body["unmatched"], 0, "{body}");
    assert_eq!(body["findings"][0]["source"], "sarif");
    assert!(body["findings"][0]["threat_id"].is_null(), "{body}");
    assert_eq!(body["findings"][0]["severity"], "high");
    assert!(
        body["findings"][0]["title"]
            .as_str()
            .unwrap()
            .contains("js/sql-injection"),
        "{body}"
    );
    let finding_id = body["findings"][0]["id"].as_str().unwrap();

    let (status, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threats}");
    assert!(threats.as_array().unwrap().is_empty(), "{threats}");

    let (status, evidence) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{evidence}");
    let finding_ev = evidence
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["related_type"] == "finding" && row["related_id"] == finding_id)
        .expect("finding evidence");
    let ev_body = finding_ev["body"].as_str().unwrap();
    assert!(ev_body.contains("js/sql-injection"), "{ev_body}");
    assert!(
        ev_body.contains("API Service") || ev_body.contains("api-service"),
        "{ev_body}"
    );

    let (status, again) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["imported"], 0, "{again}");
    assert_eq!(again["skipped"], 1, "{again}");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(
        spec_text.contains("/api/v1/threat-models/{id}/findings/import"),
        "{spec_text}"
    );
}

#[tokio::test]
async fn risk_lifecycle_advances_status_and_keeps_treatment_history() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Risk life", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Lifecycle", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let risk_id = risks.as_array().unwrap()[0]["id"].as_str().unwrap();
    assert_eq!(risks.as_array().unwrap()[0]["status"], "open");

    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "risk-view@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(invited["email"], "risk-view@example.com");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "risk-view@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer = login["token"].as_str().unwrap();
    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "mitigated"})),
            Some(viewer),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "reject", "notes": "duplicate of accepted risk"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["status"], "rejected");

    let (status, planned) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "mitigate", "notes": "gateway auth"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{planned}");
    assert_eq!(planned["status"], "treatment_planned");

    let (status, bad) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "wishful"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, mitigated) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "mitigated", "notes": "control verified in staging"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{mitigated}");
    assert_eq!(mitigated["status"], "mitigated");

    let (status, verified) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({"status": "verified"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");

    let (status, history) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{risk_id}/treatments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let rows = history.as_array().unwrap();
    assert!(rows.len() >= 3, "{history}");
    assert!(
        rows.iter()
            .any(|row| row["strategy"] == "reject" && row["status"] == "rejected"),
        "{history}"
    );
    assert!(
        rows.iter().any(
            |row| row["status"] == "mitigated" && row["notes"] == "control verified in staging"
        ),
        "{history}"
    );

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(
        spec_text.contains("/api/v1/risks/{id}/status"),
        "{spec_text}"
    );
    assert!(
        spec_text.contains("/api/v1/risks/{id}/treatments"),
        "{spec_text}"
    );
}

#[tokio::test]
async fn control_status_and_many_to_many_threat_links() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Control loop", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Controls", "environment": "production", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, controls) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            None,
            Some(&token),
        )
        .await;
    let control_id = controls.as_array().unwrap()[0]["id"].as_str().unwrap();
    let first_threat = controls.as_array().unwrap()[0]["threat_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "ctl-view@example.com",
                "password": "password123",
                "display_name": "View",
                "role": "viewer"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(invited["email"], "ctl-view@example.com");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "ctl-view@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer = login["token"].as_str().unwrap();
    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "implemented"})),
            Some(viewer),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, bad) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "wishful"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "implemented", "owner": "sec-eng", "notes": "gateway live"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["status"], "implemented");
    assert_eq!(patched["owner"], "sec-eng");
    assert_eq!(patched["notes"], "gateway live");

    let (status, na) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "not_applicable"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{na}");
    assert_eq!(na["status"], "not_applicable");

    let (status, extra) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-csrf-protection"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{extra}");
    let extra_id = extra["id"].as_str().unwrap();

    let (status, linked) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/threats"),
            Some(json!({"threat_id": extra_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{linked}");

    let (status, threats) = app
        .json(
            "GET",
            &format!("/api/v1/controls/{control_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threats}");
    let ids: Vec<&str> = threats
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .collect();
    assert!(ids.contains(&first_threat.as_str()), "{threats}");
    assert!(ids.contains(&extra_id), "{threats}");

    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let spec_text = spec.to_string();
    assert!(spec_text.contains("/api/v1/controls/{id}"), "{spec_text}");
    assert!(
        spec_text.contains("/api/v1/controls/{id}/threats"),
        "{spec_text}"
    );
    assert!(
        spec_text.contains("/api/v1/controls/{id}/verifications"),
        "{spec_text}"
    );
}

#[tokio::test]
async fn control_catalog_exposes_guidance_and_evidence_requirements() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (status, catalog) = app
        .json("GET", "/api/v1/control-catalog", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let auth = catalog
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["control_id"] == "authentication-required")
        .expect("authentication-required catalog row");
    assert!(
        auth["implementation_guidance"]
            .as_str()
            .unwrap_or("")
            .contains("authentication"),
        "{auth}"
    );
    assert!(
        auth["verification_procedure"]
            .as_str()
            .unwrap_or("")
            .contains("evidence"),
        "{auth}"
    );
    assert!(
        auth["evidence_requirements"]
            .as_str()
            .unwrap_or("")
            .contains("login"),
        "{auth}"
    );
    assert!(
        auth["objective"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("authentication"),
        "{auth}"
    );
    let isolate = catalog
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["control_id"] == "isolate-restricted-data")
        .expect("isolate-restricted-data catalog row");
    assert!(
        isolate["evidence_requirements"]
            .as_str()
            .unwrap_or("")
            .contains("not reachable"),
        "{isolate}"
    );
}

#[tokio::test]
async fn analyze_uses_linked_restricted_data_from_inventory() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Restricted data").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [{
                    "id": "api",
                    "type": "api_endpoint",
                    "name": "Orders API",
                    "properties": {"internet_exposed": true}
                }],
                "flows": [],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Customer PII", "sensitivity": "restricted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let data_id = created["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/data-objects/{data_id}"),
            Some(json!({"element_ids": ["api"]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");

    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        candidates
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["rule_id"] == "stride.disclosure-restricted-data"),
        "{candidates}"
    );
}

#[tokio::test]
async fn manual_risk_records_scores_and_can_attach_to_a_scenario() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Risk Model").await;

    let (status, free) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Residual vendor risk",
                "breakdown": dread(12)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{free}");
    assert_eq!(free["title"], "Residual vendor risk");
    assert_eq!(free["status"], "open");
    assert_eq!(free["calculated_score"], 12);
    assert_eq!(free["final_score"], 12);
    assert_eq!(free["level"], "low", "{free}");
    // The breakdown is stored, not just the total: the score can always be re-derived from it.
    let stored: i64 = free["breakdown"]["factors"]
        .as_array()
        .expect("factors")
        .iter()
        .map(|factor| factor["value"].as_i64().unwrap())
        .sum();
    assert_eq!(stored, 12, "{free}");
    assert!(free["threat_id"].is_null(), "{free}");
    assert!(free["scenario_id"].is_null(), "{free}");
    assert!(free["override_score"].is_null(), "{free}");

    let (status, blank) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "  ", "breakdown": dread(2)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank}");

    let (status, outside) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Too high", "breakdown": dread_out_of_range()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{outside}");
    assert!(
        outside["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("damage"),
        "{outside}"
    );

    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-authentication"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let (status, scenarios) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{scenarios}");
    let scenario = &scenarios.as_array().unwrap()[0];
    let scenario_id = scenario["id"].as_str().unwrap();
    let threat_id = scenario["threat_id"].as_str().unwrap();

    let (status, linked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Stolen session",
                "scenario_id": scenario_id,
                "breakdown": dread(20)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["threat_id"], threat_id);
    assert_eq!(linked["scenario_id"], scenario_id);
    assert_eq!(linked["calculated_score"], 20);
    assert_eq!(linked["level"], "medium", "{linked}");

    // A risk can hang off a threat directly, with no scenario of its own — the case the workspace's
    // threat picker sends, and one the API has to accept without inventing a scenario.
    let (status, on_threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Threat-level residual",
                "threat_id": threat_id,
                "breakdown": dread(12)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{on_threat}");
    assert_eq!(on_threat["threat_id"], threat_id, "{on_threat}");
    assert!(on_threat["scenario_id"].is_null(), "{on_threat}");

    // A threat on another model is refused, so the picker cannot cross models.
    let (status, foreign_threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Foreign threat",
                "threat_id": "not-this-threat",
                "breakdown": dread(12)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign_threat}");

    let (status, mismatch) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Wrong parent",
                "scenario_id": scenario_id,
                "threat_id": "not-this-threat",
                "breakdown": dread(2)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{mismatch}");

    let other_id = seed_project_model(&app, &token, "Other Model").await;
    let (status, foreign) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other_id}/risks"),
            Some(json!({
                "title": "Cross model",
                "scenario_id": scenario_id,
                "breakdown": dread(2)
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign}");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let titles: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["title"].as_str().unwrap())
        .collect();
    assert!(titles.contains(&"Residual vendor risk"), "{listed}");
    assert!(titles.contains(&"Stolen session"), "{listed}");
}

#[tokio::test]
async fn threat_can_gain_another_scenario() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Scenario Model").await;
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-authentication"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap();

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            Some(json!({
                "threat_id": threat_id,
                "title": "Insider copies the token",
                "description": "A support operator exports a session.",
                "actor": "support operator"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["threat_id"], threat_id);
    assert_eq!(created["title"], "Insider copies the token");
    assert_eq!(created["actor"], "support operator");
    assert_eq!(
        created["description"],
        "A support operator exports a session."
    );

    let (status, blank) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            Some(json!({"threat_id": threat_id, "title": "  "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank}");

    let other_id = seed_project_model(&app, &token, "Other Scenario Model").await;
    let (status, foreign) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other_id}/scenarios"),
            Some(json!({"threat_id": threat_id, "title": "Wrong model"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign}");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let titles: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["threat_id"] == threat_id)
        .map(|row| row["title"].as_str().unwrap())
        .collect();
    assert!(titles.len() >= 2, "{listed}");
    assert!(titles.contains(&"Insider copies the token"), "{listed}");

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap();
    assert!(
        body.contains("Insider copies the token — threat")
            && body.contains("actor support operator"),
        "{body}"
    );
}

#[tokio::test]
async fn analyze_records_owning_project_name_in_candidate_context() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Payments").await;
    let (status, architecture) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{architecture}");
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    let explanation_json = candidates
        .as_array()
        .unwrap()
        .iter()
        .find_map(|row| row["explanation_json"].as_str())
        .expect("candidate explanation");
    let explanation: Value = serde_json::from_str(explanation_json).unwrap();
    assert_eq!(
        explanation["context"]["model"]["project"]["name"], "Payments",
        "{explanation}"
    );
}

#[tokio::test]
async fn evidence_relation_must_belong_to_the_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Evidence Link").await;
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-authentication"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let (status, scenarios) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{scenarios}");
    let scenario_id = scenarios.as_array().unwrap()[0]["id"].as_str().unwrap();

    let (status, linked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Operator note",
                "body": "Watched the export",
                "related_type": "scenario",
                "related_id": scenario_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["related_id"], scenario_id);

    let (status, missing) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Ghost",
                "body": "not here",
                "related_type": "scenario",
                "related_id": "not-on-this-model"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing}");
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("not on this threat model"),
        "{missing}"
    );

    let other_id = seed_project_model(&app, &token, "Other Evidence").await;
    let (status, foreign) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Cross model",
                "body": "no",
                "related_type": "scenario",
                "related_id": scenario_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign}");
}

#[tokio::test]
async fn comment_relation_must_belong_to_the_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Comment Link").await;
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-authentication"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap();

    let (status, linked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({
                "body": "Check this threat",
                "related_type": "Threat",
                "related_id": threat_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["related_type"], "threat");
    assert_eq!(linked["related_id"], threat_id);

    let (status, missing) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({
                "body": "Ghost",
                "related_type": "threat",
                "related_id": "not-on-this-model"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing}");
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("not on this threat model"),
        "{missing}"
    );

    let (status, bad_type) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({
                "body": "Wrong kind",
                "related_type": "widget",
                "related_id": threat_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_type}");
}

#[tokio::test]
async fn rule_exception_skips_matching_rule_on_analyze() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Rule exception").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "External caller is a trusted partner gateway"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let exception_id = created["id"].as_str().unwrap();
    assert_eq!(created["rule_id"], "stride.spoofing-unauthenticated-entry");

    let (status, blank) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({"rule_id": "stride.spoofing-unauthenticated-entry", "reason": "  "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank}");

    let (status, duplicate) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "again"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let rows = candidates.as_array().unwrap();
    assert!(
        rows.iter()
            .all(|row| row["rule_id"] != "stride.spoofing-unauthenticated-entry"),
        "{candidates}"
    );
    assert!(!rows.is_empty(), "{candidates}");

    let runs = list_runs(&app, &token, &model_id).await;
    let summary: Value = serde_json::from_str(runs[0]["summary_json"].as_str().unwrap()).unwrap();
    assert!(
        summary["skipped_by_exception"].as_u64().unwrap_or(0) >= 1,
        "{summary}"
    );

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/rule-exceptions/{exception_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, expired) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "expired window",
                "expires_at": "2000-01-01T00:00:00Z"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{expired}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        after.as_array().unwrap().iter().any(|row| {
            row["rule_id"] == "stride.spoofing-unauthenticated-entry"
                && row["status"] == "candidate"
        }),
        "{after}"
    );
}

#[tokio::test]
async fn rule_exception_accepts_a_date_and_can_be_edited_while_active() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Exception edit").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // A YYYY-MM-DD expiry is accepted, like suppression expiry, and holds through that day.
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "partner gateway",
                "expires_at": today
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["expires_at"], today, "{created}");
    let id = created["id"].as_str().unwrap().to_string();

    let (status, bad) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.other",
                "reason": "bad date",
                "expires_at": "2026-02-30"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let analyze = |app_note: &str| app_note.to_string();
    let _ = analyze;
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs = list_runs(&app, &token, &model_id).await;
    let summary: Value = serde_json::from_str(runs[0]["summary_json"].as_str().unwrap()).unwrap();
    assert!(
        summary["skipped_by_exception"].as_u64().unwrap_or(0) >= 1,
        "a date-only expiry of today must still skip the rule: {summary}"
    );

    // Editing an active exception keeps its id and changes reason and expiry in place.
    let (status, updated) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({"reason": "partner gateway, reviewed", "expires_at": "2099-12-31"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["id"], id, "{updated}");
    assert_eq!(updated["reason"], "partner gateway, reviewed", "{updated}");
    assert_eq!(updated["expires_at"], "2099-12-31", "{updated}");

    // Clearing the expiry makes it never expire; omitting the reason keeps it.
    let (status, cleared) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({"expires_at": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["expires_at"].is_null(), "{cleared}");
    assert_eq!(cleared["reason"], "partner gateway, reviewed", "{cleared}");

    let (status, empty) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty}");

    let (status, blank) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({"reason": "  "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank}");

    // An expired date-only exception no longer skips, and can be revived by editing it.
    let (status, past) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({"expires_at": "2000-01-01"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{past}");
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs = list_runs(&app, &token, &model_id).await;
    let summary: Value = serde_json::from_str(runs[0]["summary_json"].as_str().unwrap()).unwrap();
    assert_eq!(
        summary["skipped_by_exception"].as_u64().unwrap_or(0),
        0,
        "a past date-only expiry must not skip the rule: {summary}"
    );

    let (status, revived) = app
        .json(
            "PATCH",
            &format!("/api/v1/rule-exceptions/{id}"),
            Some(json!({"expires_at": "2099-01-01T00:00:00Z"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revived}");
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let runs = list_runs(&app, &token, &model_id).await;
    let summary: Value = serde_json::from_str(runs[0]["summary_json"].as_str().unwrap()).unwrap();
    assert!(
        summary["skipped_by_exception"].as_u64().unwrap_or(0) >= 1,
        "{summary}"
    );

    let (status, missing) = app
        .json(
            "PATCH",
            "/api/v1/rule-exceptions/does-not-exist",
            Some(json!({"reason": "x"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
}

#[tokio::test]
async fn expired_rule_exception_can_be_renewed_without_delete() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Exception renew").await;
    let (status, first) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "temporary partner gateway",
                "expires_at": "2000-01-01T00:00:00Z"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["id"].as_str().unwrap().to_string();

    let (status, renewed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "renewed for another window",
                "expires_at": "2099-01-01T00:00:00Z"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{renewed}");
    assert_eq!(
        renewed["id"], first_id,
        "renewal must keep the expired row id: {renewed}"
    );
    assert_eq!(renewed["reason"], "renewed for another window", "{renewed}");
    assert!(
        renewed["expires_at"]
            .as_str()
            .unwrap_or("")
            .starts_with("2099-01-01"),
        "{renewed}"
    );

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let rows = listed.as_array().unwrap();
    assert_eq!(
        rows.len(),
        1,
        "renewal must not leave a duplicate exception: {listed}"
    );
    assert_eq!(rows[0]["id"], first_id, "{listed}");

    let (status, conflict) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "still active"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
}

#[tokio::test]
async fn model_membership_grants_access_to_one_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Scoped models"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, other_project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Other project"})),
            Some(&token),
        )
        .await;
    let other_project_id = other_project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Allowed", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let (_, other) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Hidden", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let other_id = other["id"].as_str().unwrap();
    let (_, elsewhere) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{other_project_id}/threat-models"),
            Some(json!({"name": "Elsewhere", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let elsewhere_id = elsewhere["id"].as_str().unwrap();

    let (status, role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "no-model-access", "permissions": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "narrow@example.com",
                "password": "password123",
                "display_name": "Narrow",
                "role": "no-model-access"
            })),
            Some(&token),
        )
        .await;
    let user_id = invited["id"].as_str().unwrap();
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "narrow@example.com", "password": "password123"})),
            None,
        )
        .await;
    let narrow = login["token"].as_str().unwrap();

    let (status, denied) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/members"),
            Some(json!({"user_id": user_id, "role_id": "role-viewer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["email"], "narrow@example.com");
    assert_eq!(created["role_name"], "viewer");

    let (status, allowed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{allowed}");
    let (status, hidden) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{other_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{hidden}");
    let (status, foreign) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{elsewhere_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{foreign}");

    let (status, locked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{locked}");

    let (status, projects) = app
        .json("GET", "/api/v1/projects", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::OK, "{projects}");
    let names: Vec<_> = projects
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["Scoped models"]);

    let (status, models) = app
        .json(
            "GET",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{models}");
    let model_names: Vec<_> = models
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(model_names, vec!["Allowed"]);

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/threat-models/{model_id}/members/{user_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn model_member_inbox_and_search_hide_other_models() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inbox scope"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, visible) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Visible Checkout", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let visible_id = visible["id"].as_str().unwrap();
    let (_, secret) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Secret Checkout", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let secret_id = secret["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{visible_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, analyzed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{visible_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyzed}");
    let _ = secret_id;

    let (status, role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "inbox-none", "permissions": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "inbox-narrow@example.com",
                "password": "password123",
                "display_name": "Inbox Narrow",
                "role": "inbox-none"
            })),
            Some(&token),
        )
        .await;
    let user_id = invited["id"].as_str().unwrap();
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "inbox-narrow@example.com", "password": "password123"})),
            None,
        )
        .await;
    let narrow = login["token"].as_str().unwrap();

    let (status, before) = app
        .json("GET", "/api/v1/candidates", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert!(before.as_array().unwrap().is_empty(), "{before}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{visible_id}/members"),
            Some(json!({"user_id": user_id, "role_id": "role-viewer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    let rows = inbox.as_array().unwrap();
    assert!(!rows.is_empty(), "{inbox}");
    assert!(
        rows.iter().all(|row| row["model_id"] == visible_id),
        "{inbox}"
    );

    let (status, found) = app
        .json("GET", "/api/v1/search?q=checkout", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let hits = found["hits"].as_array().unwrap();
    assert!(
        hits.iter()
            .any(|hit| hit["kind"] == "threat_model" && hit["title"] == "Visible Checkout"),
        "{found}"
    );
    assert!(
        hits.iter().all(|hit| hit["title"] != "Secret Checkout"),
        "{found}"
    );

    let (status, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::OK, "{dash}");
    assert_eq!(dash["projects"], 1, "{dash}");
    assert_eq!(dash["models"], 1, "{dash}");
    assert!(dash["open_candidates"].as_i64().unwrap_or(0) >= 1, "{dash}");

    let (status, audit) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{visible_id}/audit"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{audit}");
    let events = audit.as_array().unwrap();
    assert!(
        events.iter().any(|row| {
            row["resource_type"] == "threat_model_member" && row["action"] == "grant"
        }),
        "{audit}"
    );
    assert!(
        events.iter().all(|row| row["resource_id"] != secret_id),
        "{audit}"
    );
    let (status, org_audit) = app
        .json("GET", "/api/v1/audit-events", None, Some(narrow))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{org_audit}");
}

#[tokio::test]
async fn model_role_writes_only_the_granted_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Write scope"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, allowed) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Writable", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let allowed_id = allowed["id"].as_str().unwrap();
    let (_, hidden) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Not writable", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let hidden_id = hidden["id"].as_str().unwrap();
    let (status, role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "write-none", "permissions": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "writer-narrow@example.com",
                "password": "password123",
                "display_name": "Writer",
                "role": "write-none"
            })),
            Some(&token),
        )
        .await;
    let user_id = invited["id"].as_str().unwrap();
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "writer-narrow@example.com", "password": "password123"})),
            None,
        )
        .await;
    let narrow = login["token"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{allowed_id}/members"),
            Some(json!({"user_id": user_id, "role_id": "role-security-engineer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, comment) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{allowed_id}/comments"),
            Some(json!({"body": "Model role can write here"})),
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{comment}");
    let (status, denied) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{hidden_id}/comments"),
            Some(json!({"body": "Should not land"})),
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{allowed_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["kind"], "technical");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{allowed_id}/members"),
            Some(json!({"user_id": user_id, "role_id": "role-viewer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, viewer_write) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{allowed_id}/comments"),
            Some(json!({"body": "Viewer cannot write"})),
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{viewer_write}");
}

#[tokio::test]
async fn model_member_cannot_read_another_models_job() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Job scope"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let mut models = Vec::new();
    for name in ["Allowed Job", "Hidden Job"] {
        let (status, model) = app
            .json(
                "POST",
                &format!("/api/v1/projects/{project_id}/threat-models"),
                Some(json!({"name": name, "profile": "sdl"})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{model}");
        models.push(model["id"].as_str().unwrap().to_string());
    }
    for model_id in &models {
        let (status, run) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
                Some(json!({})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{run}");
    }
    let (status, allowed_runs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{}/analysis-runs", models[0]),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{allowed_runs}");
    let allowed_job = allowed_runs[0]["job_id"].as_str().unwrap();
    let allowed_run = allowed_runs[0]["id"].as_str().unwrap();
    let (status, hidden_runs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{}/analysis-runs", models[1]),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{hidden_runs}");
    let hidden_job = hidden_runs[0]["job_id"].as_str().unwrap();
    let hidden_run = hidden_runs[0]["id"].as_str().unwrap();

    let (status, role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "job-none", "permissions": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "job-scope@example.com",
                "password": "password123",
                "display_name": "Job Scope",
                "role": "job-none"
            })),
            Some(&token),
        )
        .await;
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{}/members", models[0]),
            Some(json!({"user_id": invited["id"], "role_id": "role-viewer"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "job-scope@example.com", "password": "password123"})),
            None,
        )
        .await;
    let narrow = login["token"].as_str().unwrap();

    let (status, own) = app
        .json(
            "GET",
            &format!("/api/v1/jobs/{allowed_job}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let (status, other) = app
        .json(
            "GET",
            &format!("/api/v1/jobs/{hidden_job}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{other}");
    let (status, _) = app
        .json(
            "GET",
            &format!("/api/v1/analysis-runs/{allowed_run}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, hidden) = app
        .json(
            "GET",
            &format!("/api/v1/analysis-runs/{hidden_run}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{hidden}");
}

#[tokio::test]
async fn analysis_run_persists_results_including_skipped_exceptions() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Result history").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, first) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first_id = first["id"].as_str().unwrap();
    let (status, first_results) = app
        .json(
            "GET",
            &format!("/api/v1/analysis-runs/{first_id}/results"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first_results}");
    let first_rows = first_results.as_array().unwrap();
    assert!(
        first_rows.iter().any(|row| {
            row["rule_id"] == "stride.spoofing-unauthenticated-entry"
                && row["disposition"] == "recorded"
        }),
        "{first_results}"
    );
    assert!(
        first_rows
            .iter()
            .all(|row| row["disposition"] == "recorded"),
        "{first_results}"
    );

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "Trusted partner gateway"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, second) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second_id = second["id"].as_str().unwrap();
    assert_ne!(first_id, second_id);
    let (status, second_results) = app
        .json(
            "GET",
            &format!("/api/v1/analysis-runs/{second_id}/results"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second_results}");
    let second_rows = second_results.as_array().unwrap();
    assert!(
        second_rows.iter().any(|row| {
            row["rule_id"] == "stride.spoofing-unauthenticated-entry"
                && row["disposition"] == "skipped_exception"
        }),
        "{second_results}"
    );
    assert!(
        second_rows
            .iter()
            .any(|row| row["disposition"] == "recorded"),
        "{second_results}"
    );

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap();
    assert!(
        body.contains("stride.spoofing-unauthenticated-entry")
            && body.contains("Trusted partner gateway"),
        "{body}"
    );
}

#[tokio::test]
async fn model_reference_cites_a_record_on_that_model_only() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Cited Model").await;
    let other_id = seed_project_model(&app, &token, "Other Cited Model").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Residual vendor risk", "breakdown": dread(7)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();

    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "risk",
                "related_id": risk_id,
                "title": "Vendor questionnaire",
                "url": "https://example.com/vendor-questionnaire"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let reference_id = created["id"].as_str().unwrap();
    assert_eq!(created["related_type"], "risk");
    assert_eq!(created["url"], "https://example.com/vendor-questionnaire");

    let (status, ghost) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "risk",
                "related_id": "missing-risk",
                "title": "Nope",
                "url": "https://example.com/nope"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{ghost}");
    assert!(
        ghost["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not on this threat model"),
        "{ghost}"
    );

    let (status, bad_url) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "risk",
                "related_id": risk_id,
                "title": "Script",
                "url": "javascript:alert(1)"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_url}");

    let (status, duplicate) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "Risk",
                "related_id": risk_id,
                "title": "Again",
                "url": "https://example.com/vendor-questionnaire"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");

    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/references"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    let (status, other) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{other_id}/references"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert!(other.as_array().unwrap().is_empty(), "{other}");

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap();
    assert!(
        body.contains("Vendor questionnaire")
            && body.contains("https://example.com/vendor-questionnaire"),
        "{body}"
    );

    let (status, _) = app
        .json(
            "DELETE",
            &format!("/api/v1/references/{reference_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/references"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(after.as_array().unwrap().is_empty(), "{after}");
}

#[tokio::test]
async fn a_rescored_risk_keeps_its_history_through_an_export() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export rescore").await;
    let risks = format!("/api/v1/threat-models/{model_id}/risks");

    // A DREAD risk, then the organization switches to CVSS and the risk is re-scored onto it.
    let (status, risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({"title": "Insider abuse", "breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Export CVSS", "definition": {"method": "cvss_31"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, rescored) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rescored}");
    assert_eq!(rescored["risk"]["original_score"], 30, "{rescored}");

    // The history has to travel with the file: an export is the artefact an auditor reads, and a
    // current total with no first total silently rewrites when the number was reached.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("original_scoring_method: dread"), "{yaml}");
    assert!(yaml.contains("original_score: 30"), "{yaml}");

    let edited = yaml.replace("Insider abuse", "Imported insider abuse");
    let (status, committed) = app.import_and_commit(&token, &model_id, &edited).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, imported) = app.json("GET", &risks, None, Some(&token)).await;
    let row = &imported.as_array().unwrap()[0];
    assert_eq!(row["title"], "Imported insider abuse", "{imported}");
    assert_eq!(row["scoring_method"], "cvss_31", "{imported}");
    assert_eq!(row["calculated_score"], 98, "{imported}");
    assert_eq!(row["original_scoring_method"], "dread", "{imported}");
    assert_eq!(row["original_score"], 30, "{imported}");
    // The original breakdown is carried too, so the history is not just a number.
    assert!(
        row["original_breakdown_json"]
            .as_str()
            .unwrap_or("")
            .contains("\"method\":\"dread\""),
        "{imported}"
    );
}

#[tokio::test]
async fn export_round_trips_risks_and_threats() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export security").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Residual vendor risk",
                "breakdown": {
                    "method": "dread",
                    "factors": [
                        {"factor": "damage", "value": 8},
                        {"factor": "reproducibility", "value": 6},
                        {"factor": "exploitability", "value": 7},
                        {"factor": "affected_users", "value": 5},
                        {"factor": "discoverability", "value": 4}
                    ]
                }
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["calculated_score"], 30, "{risk}");
    assert_eq!(risk["level"], "high", "{risk}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("Residual vendor risk"), "{yaml}");
    assert!(yaml.contains("security:"), "{yaml}");
    assert!(yaml.contains("calculated_breakdown"), "{yaml}");

    let edited = yaml.replace("Residual vendor risk", "Imported vendor risk");
    let (status, committed) = app.import_and_commit(&token, &model_id, &edited).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    let titles: Vec<_> = risks
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, vec!["Imported vendor risk"], "{risks}");
    // The breakdown survives the round trip, and the score is re-derived from it rather than
    // trusted from the file.
    let imported = &risks.as_array().unwrap()[0];
    assert_eq!(imported["calculated_score"], 30, "{risks}");
    let factors: Vec<i64> = imported["breakdown"]["factors"]
        .as_array()
        .expect("factors")
        .iter()
        .map(|factor| factor["value"].as_i64().unwrap())
        .collect();
    assert_eq!(factors, vec![8, 6, 7, 5, 4], "{risks}");
}

#[tokio::test]
async fn a_multi_method_risk_model_can_score_its_own_breakdown() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // A stored matrix model is normalized to its own method and axes, so the organization's
    // default scoring switches to the matrix without disturbing the other models.
    let (status, stored) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Compact matrix",
                "definition": {"method": "matrix", "likelihood": [1, 2, 3], "impact": [1, 2, 3]},
                "is_default": true
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{stored}");
    let definition: Value =
        serde_json::from_str(stored["definition_json"].as_str().unwrap()).unwrap();
    assert_eq!(definition["method"], "matrix", "{stored}");
    assert_eq!(
        definition["likelihood"].as_array().unwrap().len(),
        3,
        "{stored}"
    );

    let model_id = seed_project_model(&app, &token, "Fallback").await;

    // A DREAD breakdown no longer matches the active model, and is refused rather than scored
    // against a matrix it was not written for.
    let (status, refused) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "DREAD on a matrix model", "breakdown": dread(20)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    // The matrix breakdown scores 9 (3x3), and this ladder reads the top of a 3x3 as critical.
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Matrix risk", "breakdown": matrix(3, 3)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["calculated_score"], 9, "{risk}");
    assert_eq!(risk["level"], "critical", "{risk}");
    assert_eq!(risk["scoring_method"], "matrix", "{risk}");
}

#[tokio::test]
async fn cvss_scoring_drives_risk_records_overrides_and_the_release_gate() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // The seeded global CVSS model exists and can be made the organization default.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let cvss_model = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "CVSS v3.1 base")
        .expect("the seeded CVSS model")
        .clone();
    assert!(
        cvss_model["definition_json"]
            .as_str()
            .unwrap()
            .contains("\"method\":\"cvss_31\""),
        "{cvss_model}"
    );

    let (status, own) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Org CVSS",
                "definition": {"method": "cvss_31"},
                "is_default": true
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{own}");
    assert_eq!(own["is_default"], true, "{own}");

    let model_id = seed_project_model(&app, &token, "CVSS risk").await;

    // AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H is 9.8 critical in the specification.
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Remote code execution",
                "breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["calculated_score"], 98, "{risk}");
    assert_eq!(risk["final_score"], 98, "{risk}");
    assert_eq!(risk["level"], "critical", "{risk}");
    assert_eq!(risk["scoring_method"], "cvss_31", "{risk}");
    assert_eq!(risk["breakdown"]["method"], "cvss_31", "{risk}");
    assert_eq!(risk["breakdown"]["attack_vector"], "network", "{risk}");
    assert_eq!(
        risk["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "{risk}"
    );

    // A lower reading scores lower and lands in its own band: 6.1 medium, from the same metrics
    // with restricted impact and a user who must interact.
    let (status, medium) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Reflected content",
                "breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{medium}");
    assert_eq!(medium["calculated_score"], 61, "{medium}");
    assert_eq!(medium["level"], "medium", "{medium}");

    // An unknown metric value is refused with the metric named.
    let (status, bad) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Bad metric",
                "breakdown": {
                    "method": "cvss_31",
                    "attack_vector": "satellite",
                    "attack_complexity": "low",
                    "privileges_required": "none",
                    "user_interaction": "none",
                    "scope": "unchanged",
                    "confidentiality": "high",
                    "integrity": "high",
                    "availability": "high"
                }
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    assert!(
        bad["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("attack_vector"),
        "{bad}"
    );

    // The gate reads the band, so the open critical CVSS risk blocks the release by default.
    let (status, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    assert_eq!(gate["allowed"], false, "{gate}");
    assert_eq!(gate["blockers"][0]["subject_id"], risk["id"], "{gate}");

    // The override has to be a CVSS breakdown, and a downgrade still needs its reason.
    let risk_id = risk["id"].as_str().unwrap();
    let (status, bare) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
                "reason": ""
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bare}");

    let (status, overridden) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
                "reason": "Exploitation needs a local foothold that is separately controlled"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{overridden}");
    assert_eq!(overridden["override_score"], 38, "{overridden}");
    assert_eq!(overridden["final_score"], 38, "{overridden}");
    assert_eq!(overridden["level"], "low", "{overridden}");
    assert_eq!(overridden["override_direction"], "down", "{overridden}");

    // Once every open risk reads below the threshold, the gate lets the release through.
    let (status, cleared) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["allowed"], true, "{cleared}");

    // A report states the vector behind a CVSS total, so a reader can reproduce the score instead
    // of taking the number on trust. The override's vector is the one behind the final score.
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(
        body.contains("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
        "{body}"
    );
    assert!(
        body.contains("score=3.8"),
        "the override's total prints on the CVSS scale: {body}"
    );
}

#[tokio::test]
async fn a_models_own_release_policy_decides_whether_it_may_publish() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Gate policy").await;

    // A medium risk: the platform default (`high`) would let it through, so it is the case that
    // tells a stricter stored policy apart from the default.
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Medium exposure", "breakdown": dread(20)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["level"], "medium", "{risk}");

    // With no stored policy the platform defaults are in force, and they are reported as default
    // rather than as a custom policy that happens to match.
    let (status, initial) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["is_custom"], false, "{initial}");
    assert_eq!(initial["policy"]["fail_on_level"], "high", "{initial}");
    let (status, allowed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{allowed}");
    assert_eq!(allowed["allowed"], true, "{allowed}");

    // Storing a stricter bar changes what both the gate and the publish transition answer.
    let (status, stored) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(json!({"policy": {
                "fail_on_level": "medium",
                "fail_on_finding_severity": "high",
                "require_controls_verified": false,
                "fail_on_expired_acceptance": true
            }})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["is_custom"], true, "{stored}");
    assert_eq!(stored["policy"]["fail_on_level"], "medium", "{stored}");
    assert!(stored["updated_at"].is_string(), "{stored}");

    let (status, blocked) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{blocked}");
    assert_eq!(blocked["allowed"], false, "{blocked}");
    assert_eq!(blocked["policy"]["fail_on_level"], "medium", "{blocked}");
    assert_eq!(
        blocked["blockers"][0]["subject_id"], risk["id"],
        "{blocked}"
    );

    // The publish transition judges with the same stored policy, so a model the gate refuses
    // cannot be published by taking the other path.
    let (status, submitted) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "in_review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");
    let (status, approved) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "approved"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let (status, published) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the stored policy must refuse the publish: {published}"
    );
    assert!(
        published["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("open_high_risk"),
        "{published}"
    );

    // A caller can still ask a different question for one read, and the override starts from the
    // stored policy rather than resetting the fields it does not name.
    let (status, asked) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate?fail_on_level=critical"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    assert_eq!(asked["allowed"], true, "{asked}");
    assert_eq!(asked["policy"]["fail_on_level"], "critical", "{asked}");
    assert_eq!(
        asked["policy"]["fail_on_expired_acceptance"], true,
        "an unnamed field keeps the stored value: {asked}"
    );

    // The report states the bar its posture was judged by, so a reader is not left to infer it
    // from the verdict. It is generated while the stricter policy is still stored.
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("## Release Policy"), "{body}");
    assert!(
        body.contains(
            "Blocks risks at medium or above, findings at high or above, no expired acceptance."
        ),
        "{body}"
    );

    // A policy naming a severity the platform does not have is refused rather than stored, so a
    // typo cannot become a bar that passes everything.
    let (status, bad) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(json!({"policy": {"fail_on_level": "super-high"}})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    // Clearing it puts the platform defaults back in force.
    let (status, cleared) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(json!({"policy": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["is_custom"], false, "{cleared}");
    assert_eq!(cleared["policy"]["fail_on_level"], "high", "{cleared}");
    let (status, open_again) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{open_again}");
    assert_eq!(open_again["allowed"], true, "{open_again}");
}

#[tokio::test]
async fn a_risk_can_be_scored_again_after_the_organization_changes_its_model() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Rescore").await;
    let risks = format!("/api/v1/threat-models/{model_id}/risks");

    // A DREAD risk exists while DREAD is the organization default.
    let (status, risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({"title": "Insider abuse", "breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    assert_eq!(risk["calculated_score"], 30, "{risk}");
    assert!(
        risk["original_score"].is_null(),
        "a first-pass risk has no history yet: {risk}"
    );
    // The seeded DREAD model, so re-scoring back onto it can name the model explicitly.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let dread_model_id = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "Default DREAD")
        .expect("the seeded DREAD model")["id"]
        .as_str()
        .unwrap()
        .to_string();

    // The organization switches to CVSS. Overriding is now refused, which is why re-scoring has to
    // exist: an override keeps the risk's own method.
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Rescore CVSS", "definition": {"method": "cvss_31"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, refused) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({"breakdown": dread(20), "reason": "still DREAD"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    // Re-scoring onto CVSS records the first score as history and keeps the original intact.
    let (status, rescored) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rescored}");
    assert_eq!(rescored["first_rescore"], true, "{rescored}");
    assert_eq!(rescored["previous_score"], 30, "{rescored}");
    assert_eq!(rescored["previous_method"], "dread", "{rescored}");
    assert_eq!(rescored["scoring_method"], "cvss_31", "{rescored}");
    let view = &rescored["risk"];
    assert_eq!(view["calculated_score"], 98, "{rescored}");
    assert_eq!(view["final_score"], 98, "{rescored}");
    assert_eq!(view["level"], "critical", "{rescored}");
    assert_eq!(view["original_scoring_method"], "dread", "{rescored}");
    assert_eq!(view["original_score"], 30, "{rescored}");
    assert!(view["rescored_by"].is_string(), "{rescored}");

    // A second re-score changes the current numbers and leaves the original alone.
    let (status, again) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["first_rescore"], false, "{again}");
    assert_eq!(again["previous_score"], 98, "{again}");
    assert_eq!(again["risk"]["calculated_score"], 61, "{again}");
    assert_eq!(
        again["risk"]["original_score"], 30,
        "the original is the first score, not the previous one: {again}"
    );

    // Re-scoring within the risk's own method keeps an override, which still belongs to it.
    let (status, overridden) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({
                "breakdown": cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"),
                "reason": "Local foothold is separately controlled"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{overridden}");
    assert_eq!(overridden["override_score"], 38, "{overridden}");
    let (status, same_method) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{same_method}");
    assert_eq!(same_method["risk"]["override_score"], 38, "{same_method}");
    assert_eq!(same_method["risk"]["final_score"], 38, "{same_method}");
    assert!(
        same_method["cleared_override_reason"].is_null(),
        "an override in the same method is kept: {same_method}"
    );

    // Re-scoring onto another method cannot keep it: the two scales are not comparable. Asking to
    // keep it is refused, and not asking discards it and says so.
    let (status, refused_keep) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": dread(20), "keep_override": true, "risk_model_id": dread_model_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused_keep}");
    assert!(
        refused_keep["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("cannot be kept"),
        "{refused_keep}"
    );
    let (status, dropped) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": dread(20), "risk_model_id": dread_model_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{dropped}");
    assert_eq!(dropped["risk"]["scoring_method"], "dread", "{dropped}");
    assert_eq!(dropped["risk"]["final_score"], 20, "{dropped}");
    assert!(
        dropped["risk"]["override_score"].is_null(),
        "the cross-method override is gone: {dropped}"
    );
    assert_eq!(
        dropped["cleared_override_reason"], "Local foothold is separately controlled",
        "the discarded figure is reported, not silently dropped: {dropped}"
    );
    assert_eq!(
        dropped["risk"]["original_score"], 30,
        "re-scoring never rewrites the original: {dropped}"
    );

    // A model the organization cannot see is not found rather than accepted.
    let (status, unknown) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": dread(20), "risk_model_id": "no-such-model"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");
}

#[tokio::test]
async fn a_score_preview_answers_without_recording_a_risk() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Preview").await;

    // DREAD is the active default.
    let (status, preview) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risk-score-preview"),
            Some(json!({"breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["score"], 30, "{preview}");
    assert_eq!(preview["level"], "high", "{preview}");
    assert_eq!(preview["scoring_method"], "dread", "{preview}");
    assert!(preview["vector"].is_null(), "{preview}");

    // A CVSS breakdown is answered with its base score and its vector.
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Preview CVSS", "definition": {"method": "cvss_31"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, cvss_preview) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risk-score-preview"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cvss_preview}");
    assert_eq!(cvss_preview["score"], 98, "{cvss_preview}");
    assert_eq!(cvss_preview["level"], "critical", "{cvss_preview}");
    assert_eq!(
        cvss_preview["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "{cvss_preview}"
    );

    // The preview is a read: nothing was recorded, and a mismatch is refused the same way a create
    // would refuse it rather than answered with a score.
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert!(risks.as_array().unwrap().is_empty(), "{risks}");
    let (status, mismatch) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risk-score-preview"),
            Some(json!({"breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{mismatch}");
    assert!(
        mismatch["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("does not match"),
        "{mismatch}"
    );
    // An unknown metric value is named rather than clamped, exactly as on create.
    let (status, outside) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risk-score-preview"),
            Some(json!({
                "breakdown": {
                    "method": "cvss_31",
                    "attack_vector": "satellite",
                    "attack_complexity": "low",
                    "privileges_required": "none",
                    "user_interaction": "none",
                    "scope": "unchanged",
                    "confidentiality": "high",
                    "integrity": "high",
                    "availability": "high"
                }
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{outside}");
    assert!(
        outside["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("attack_vector"),
        "{outside}"
    );
}

#[tokio::test]
async fn the_whole_risk_scoring_flow_works_as_one_story() {
    // Each piece of the risk work has its own test; this one walks the flow a team actually
    // follows, so a change to one step that quietly breaks the next is caught. It is deliberately
    // one story: pick a method, score, switch method, move the risk over, decide the release.
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Story").await;
    let risks = format!("/api/v1/threat-models/{model_id}/risks");

    // 1. The platform default is DREAD, and the seeded global models are visible.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let names: Vec<&str> = models
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["is_default"] == true)
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert_eq!(names, vec!["Default DREAD"], "{models}");

    // 2. Score a risk under it.
    let (status, dread_risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({"title": "Insider abuse", "breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{dread_risk}");
    assert_eq!(dread_risk["scoring_method"], "dread", "{dread_risk}");
    assert_eq!(dread_risk["level"], "high", "{dread_risk}");
    let risk_id = dread_risk["id"].as_str().unwrap();

    // 3. The organization decides to score with CVSS instead, by promoting the seeded global one.
    let cvss_global = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "CVSS v3.1 base")
        .expect("the seeded CVSS model")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, promoted) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{cvss_global}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{promoted}");
    assert!(promoted["organization_id"].is_string(), "{promoted}");

    // 4. The DREAD risk cannot be overridden any more, which is the friction re-scoring answers.
    let (status, refused) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/override"),
            Some(json!({"breakdown": dread(20), "reason": "still DREAD"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    // 5. It is re-scored onto CVSS, keeping the first total as history.
    let (status, rescored) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/rescore"),
            Some(json!({"breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rescored}");
    assert_eq!(rescored["first_rescore"], true, "{rescored}");
    assert_eq!(rescored["risk"]["calculated_score"], 98, "{rescored}");
    assert_eq!(
        rescored["risk"]["original_scoring_method"], "dread",
        "{rescored}"
    );
    assert_eq!(rescored["risk"]["original_score"], 30, "{rescored}");

    // 6. The model's release bar is stricter than the platform default, and the gate honours it.
    let (status, stored) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(json!({"policy": {"fail_on_level": "critical"}})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    let (status, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    assert_eq!(gate["policy"]["fail_on_level"], "critical", "{gate}");
    assert_eq!(
        gate["allowed"], false,
        "9.8 is critical under the stored bar: {gate}"
    );
    assert_eq!(gate["blockers"][0]["subject_id"], risk_id, "{gate}");

    // 7. Accepting the risk settles it without lowering the score, and the gate lets the release
    //    through because an acceptance is a decision, not open work.
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "accept", "notes": "Accepted for the pilot"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(
        accepted["final_score"], 98,
        "accepting does not rescore: {accepted}"
    );
    let (_, cleared) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(cleared["allowed"], true, "{cleared}");

    // 8. The report carries the bar, and the technical report carries the score on its own scale,
    //    the vector behind it, and the total it was first scored with. The executive summary states
    //    the bar and the top risks; the vectors are the technical report's detail.
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("Blocks risks at critical or above"), "{body}");
    assert!(
        body.contains("Insider abuse (score 9.8, critical)"),
        "{body}"
    );

    let (status, technical) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{technical}");
    let detail = technical["body"].as_str().unwrap_or("");
    assert!(detail.contains("score=9.8"), "{detail}");
    assert!(
        detail.contains("— CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "{detail}"
    );
    assert!(detail.contains("(first scored dread 30)"), "{detail}");

    // 9. The export carries the whole story, and importing it back keeps it.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("original_scoring_method: dread"), "{yaml}");
    assert!(yaml.contains("original_score: 30"), "{yaml}");
    let (status, committed) = app.import_and_commit(&token, &model_id, &yaml).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, imported) = app.json("GET", &risks, None, Some(&token)).await;
    let row = &imported.as_array().unwrap()[0];
    assert_eq!(row["scoring_method"], "cvss_31", "{imported}");
    assert_eq!(row["original_scoring_method"], "dread", "{imported}");
    assert_eq!(row["original_score"], 30, "{imported}");
    // The stored policy is not part of a model file, so the organization's own bar survives the
    // import rather than being lost or replaced by a default.
    let (_, policy_after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy_after["is_custom"], true, "{policy_after}");
    assert_eq!(
        policy_after["policy"]["fail_on_level"], "critical",
        "{policy_after}"
    );
}

#[tokio::test]
async fn an_organization_risk_model_can_be_renamed_and_removed() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, created) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Standrad DREAD", "definition": {"method": "dread"}})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap();
    assert_eq!(created["is_default"], false, "{created}");

    // A mistyped name is not permanent.
    let (status, renamed) = app
        .json(
            "PATCH",
            &format!("/api/v1/risk-models/{id}"),
            Some(json!({"name": "Standard DREAD"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["name"], "Standard DREAD", "{renamed}");
    let (_, listed) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == id && row["name"] == "Standard DREAD"),
        "{listed}"
    );

    // An empty name is refused rather than stored as a blank row.
    let (status, blank) = app
        .json(
            "PATCH",
            &format!("/api/v1/risk-models/{id}"),
            Some(json!({"name": "   "})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank}");

    // The seeded global models are shared with every tenant, so they are refused rather than
    // edited. The interface promotes one by copying it, and the copy is what can be renamed.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let global_id = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["organization_id"].is_null())
        .expect("a seeded global model")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, global_rename) = app
        .json(
            "PATCH",
            &format!("/api/v1/risk-models/{global_id}"),
            Some(json!({"name": "Mine now"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{global_rename}");
    let (status, global_delete) = app
        .json(
            "DELETE",
            &format!("/api/v1/risk-models/{global_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{global_delete}");

    // A model the organization cannot see is not found, so an id cannot be probed.
    let (status, unknown) = app
        .json(
            "PATCH",
            "/api/v1/risk-models/no-such-model",
            Some(json!({"name": "Ghost"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");

    // A model that is the organization default is refused rather than removed: every risk's band
    // is read against it, so deleting it would silently move the organization to the fallback.
    let (status, promoted) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{id}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{promoted}");
    assert_eq!(promoted["is_default"], true, "{promoted}");
    let (status, refused) = app
        .json(
            "DELETE",
            &format!("/api/v1/risk-models/{id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("organization default"),
        "{refused}"
    );

    // Pointing the default elsewhere makes it removable.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{global_id}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, removed) = app
        .json(
            "DELETE",
            &format!("/api/v1/risk-models/{id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{removed}");
    let (_, after) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    assert!(
        !after.as_array().unwrap().iter().any(|row| row["id"] == id),
        "{after}"
    );
}

#[tokio::test]
async fn a_global_risk_model_can_be_selected_as_the_organization_default() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // The seeded CVSS and matrix models are visible but global. Selecting one has to work without
    // editing the shared row, so the call copies it into the organization.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let cvss_global = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "CVSS v3.1 base")
        .expect("the seeded CVSS model")
        .clone();
    assert!(cvss_global["organization_id"].is_null(), "{cvss_global}");

    let (status, selected) = app
        .json(
            "POST",
            &format!(
                "/api/v1/risk-models/{}/default",
                cvss_global["id"].as_str().unwrap()
            ),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{selected}");
    assert_eq!(selected["is_default"], true, "{selected}");
    assert_eq!(selected["name"], "CVSS v3.1 base", "{selected}");
    assert!(
        selected["organization_id"].is_string(),
        "the selection is an organization row, not an edit to the global one: {selected}"
    );
    assert_ne!(
        selected["id"], cvss_global["id"],
        "the global row must not be promoted in place: {selected}"
    );

    // The global row is untouched, so another organization still sees the fallback it was.
    let (_, after) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let still_global = after
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == cvss_global["id"])
        .expect("the global row");
    assert_eq!(still_global["is_default"], false, "{still_global}");
    assert!(still_global["organization_id"].is_null(), "{still_global}");

    // New risks are now scored with CVSS.
    let model_id = seed_project_model(&app, &token, "Global selection").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Selected model risk",
                "breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["scoring_method"], "cvss_31", "{risk}");
    assert_eq!(risk["calculated_score"], 98, "{risk}");

    // Promoting an organization row directly still works, and replaces the previous selection.
    let (status, matrix_org) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Org matrix", "definition": {"method": "matrix"}})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{matrix_org}");
    let (status, promoted) = app
        .json(
            "POST",
            &format!(
                "/api/v1/risk-models/{}/default",
                matrix_org["id"].as_str().unwrap()
            ),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{promoted}");
    assert_eq!(promoted["id"], matrix_org["id"], "{promoted}");
    let (_, defaults) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let organization_defaults: Vec<&Value> = defaults
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["is_default"] == true && row["organization_id"].is_string())
        .collect();
    assert_eq!(
        organization_defaults.len(),
        1,
        "exactly one organization default at a time: {defaults}"
    );
    assert_eq!(
        organization_defaults[0]["id"], matrix_org["id"],
        "{defaults}"
    );
}

#[tokio::test]
async fn the_three_scoring_methods_coexist_and_only_the_band_follows_the_default() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Three methods").await;
    let risks = format!("/api/v1/threat-models/{model_id}/risks");

    // One risk per method, each scored while its own method is the organization default.
    let (status, dread_risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({"title": "DREAD risk", "breakdown": dread(30)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{dread_risk}");
    assert_eq!(dread_risk["scoring_method"], "dread", "{dread_risk}");

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "CVSS org", "definition": {"method": "cvss_31"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, cvss_risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({
                "title": "CVSS risk",
                "breakdown": cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{cvss_risk}");
    assert_eq!(cvss_risk["scoring_method"], "cvss_31", "{cvss_risk}");
    assert_eq!(cvss_risk["calculated_score"], 98, "{cvss_risk}");

    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Matrix org", "definition": {"method": "matrix"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, matrix_risk) = app
        .json(
            "POST",
            &risks,
            Some(json!({"title": "Matrix risk", "breakdown": matrix(3, 3)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{matrix_risk}");
    assert_eq!(matrix_risk["scoring_method"], "matrix", "{matrix_risk}");

    // All three sit on the same model at once, and each keeps the method it was scored with.
    let (status, rows) = app.json("GET", &risks, None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    let by_method = |method: &str| -> Value {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| row["scoring_method"] == method)
            .unwrap_or_else(|| panic!("no {method} risk in {rows}"))
            .clone()
    };
    assert_eq!(rows.as_array().unwrap().len(), 3, "{rows}");
    assert_eq!(by_method("dread")["calculated_score"], 30, "{rows}");
    assert_eq!(by_method("cvss_31")["calculated_score"], 98, "{rows}");
    assert_eq!(by_method("matrix")["calculated_score"], 9, "{rows}");

    // While the matrix model is the default, its 5x5 ladder labels every row: 9 reads medium, the
    // DREAD risk's 30 is above its top cutoff so it reads critical, and 98 is above every cutoff
    // too. Each row's own stored total is untouched.
    assert_eq!(by_method("matrix")["level"], "medium", "{rows}");
    assert_eq!(by_method("dread")["level"], "critical", "{rows}");
    assert_eq!(by_method("cvss_31")["level"], "critical", "{rows}");

    // Switching back to DREAD re-reads the matrix risk against the DREAD ladder instead.
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(
                json!({"name": "DREAD org", "definition": {"method": "dread"}, "is_default": true}),
            ),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, reread) = app.json("GET", &risks, None, Some(&token)).await;
    let level_of = |method: &str| -> String {
        reread
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scoring_method"] == method)
            .and_then(|row| row["level"].as_str())
            .unwrap_or_default()
            .to_string()
    };
    // The DREAD ladder is in force, so every row is re-read by it while its own numbers stay put:
    // the DREAD risk keeps its 30 (high), the matrix risk's 9 now reads low, and the CVSS risk's
    // 98 is above every DREAD cutoff so it stays the top band rather than being clamped.
    assert_eq!(level_of("dread"), "high", "{reread}");
    assert_eq!(level_of("matrix"), "low", "{reread}");
    assert_eq!(level_of("cvss_31"), "critical", "{reread}");
}

#[tokio::test]
async fn a_matrix_era_definition_without_axes_falls_back_to_dread() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // A definition that names no method is read as DREAD, and one that names the matrix method
    // without its axes cannot score anything, so it is normalized to the method's own defaults.
    let (status, stored) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({
                "name": "Empty matrix",
                "definition": {"method": "matrix"},
                "is_default": true
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{stored}");
    let definition: Value =
        serde_json::from_str(stored["definition_json"].as_str().unwrap()).unwrap();
    assert_eq!(definition["method"], "matrix", "{stored}");
    assert_eq!(
        definition["likelihood"].as_array().map(Vec::len),
        Some(5),
        "an unusable matrix is filled in with its own default axis: {stored}"
    );

    let model_id = seed_project_model(&app, &token, "Fallback").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Fallback risk", "breakdown": matrix(4, 4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["calculated_score"], 16, "{risk}");
    assert_eq!(risk["level"], "critical", "{risk}");
}

#[tokio::test]
async fn export_round_trips_findings_and_evidence() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export findings").await;
    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, findings) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{findings}");
    let finding_id = findings[0]["id"].as_str().unwrap();
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Lab capture",
                "body": "{\"text\":\"seen in staging\"}",
                "related_type": "finding",
                "related_id": finding_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains("js/sql-injection: Query built from user input.")
            && yaml.contains("Lab capture"),
        "{yaml}"
    );

    let edited = yaml.replace(
        "js/sql-injection: Query built from user input.",
        "Imported scanner finding",
    );
    let (status, committed) = app.import_and_commit(&token, &model_id, &edited).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let titles: Vec<_> = after
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, vec!["Imported scanner finding"], "{after}");
    let (status, notes) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{notes}");
    assert!(
        notes
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["title"] == "Lab capture" && row["related_id"] == after[0]["id"]),
        "{notes}"
    );
}

#[tokio::test]
async fn export_round_trips_candidates_and_rule_exceptions() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export review").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    let original = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule_id"] == "stride.spoofing-unauthenticated-entry")
        .unwrap();
    let original_title = original["title"].as_str().unwrap();
    let (status, exception) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "Trusted partner gateway"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{exception}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains(original_title) && yaml.contains("Trusted partner gateway"),
        "{yaml}"
    );

    let edited = yaml.replace(original_title, "Imported spoofing candidate");
    let (status, committed) = app.import_and_commit(&token, &model_id, &edited).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(
        after.as_array().unwrap().iter().any(|row| {
            row["title"] == "Imported spoofing candidate"
                && row["rule_id"] == "stride.spoofing-unauthenticated-entry"
                && row["status"] == "candidate"
        }),
        "{after}"
    );
    let (status, exceptions) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{exceptions}");
    assert_eq!(exceptions.as_array().unwrap().len(), 1, "{exceptions}");
    assert_eq!(
        exceptions[0]["reason"], "Trusted partner gateway",
        "{exceptions}"
    );
}

#[tokio::test]
async fn export_round_trips_treatments_and_verifications() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export history").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Residual vendor risk", "breakdown": dread(7)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, treated) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "mitigate",
                "notes": "Ticket SEC-42"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treated}");
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "authentication-required"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap();
    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "fail",
                "notes": "Auth still optional"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains("Ticket SEC-42") && yaml.contains("Auth still optional"),
        "{yaml}"
    );

    let edited = yaml.replace("Ticket SEC-42", "Imported ticket SEC-99");
    let (status, committed) = app.import_and_commit(&token, &model_id, &edited).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    let imported_risk = risks.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, treatments) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{imported_risk}/treatments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treatments}");
    assert!(
        treatments.as_array().unwrap().iter().any(|row| {
            row["strategy"] == "mitigate" && row["notes"] == "Imported ticket SEC-99"
        }),
        "{treatments}"
    );
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(
        body.contains("verification fail") && body.contains("Auth still optional"),
        "{body}"
    );
}

#[tokio::test]
async fn export_keeps_accepted_threat_linked_to_its_candidate() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Export origin").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    let original = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule_id"] == "stride.spoofing-unauthenticated-entry")
        .unwrap();
    let candidate_id = original["id"].as_str().unwrap();
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    let (status, committed) = app.import_and_commit(&token, &model_id, &yaml).await;
    assert_eq!(status, StatusCode::OK, "{committed}");

    let (status, threats) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threats}");
    let linked = threats
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["candidate_id"].is_string())
        .expect("accepted threat should still cite its candidate");
    let linked_id = linked["candidate_id"].as_str().unwrap();
    let (status, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(
        after.as_array().unwrap().iter().any(|row| {
            row["id"] == linked_id && row["rule_id"] == "stride.spoofing-unauthenticated-entry"
        }),
        "{after}"
    );
}

#[tokio::test]
async fn snapshot_restore_rolls_back_security_records() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Snapshot rollback").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, empty) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "empty"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{empty}");
    let empty_id = empty["id"].as_str().unwrap().to_string();

    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Baseline vendor risk", "breakdown": dread(4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let (status, baseline) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "baseline"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{baseline}");
    let baseline_id = baseline["id"].as_str().unwrap().to_string();

    let (status, later) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Later vendor risk", "breakdown": dread(8)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{later}");
    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{baseline_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    let titles: Vec<_> = risks
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, vec!["Baseline vendor risk"], "{risks}");
    let (status, findings) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{findings}");
    assert!(findings.as_array().unwrap().is_empty(), "{findings}");

    let (status, rolled) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{empty_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rolled}");
    let (status, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    assert!(risks.as_array().unwrap().is_empty(), "{risks}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_comments() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Snapshot comments").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Baseline vendor risk", "breakdown": dread(4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, comment) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({
                "body": "Baseline review note",
                "related_type": "risk",
                "related_id": risk_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{comment}");
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "with note"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, later) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "Later review note"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{later}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, comments) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{comments}");
    let rows = comments.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{comments}");
    assert_eq!(rows[0]["body"], "Baseline review note", "{comments}");
    let (status, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{risks}");
    assert_eq!(
        rows[0]["related_id"],
        risks.as_array().unwrap()[0]["id"],
        "{comments}"
    );
}

#[tokio::test]
async fn technical_report_lists_model_comments() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Report comments").await;
    let (status, comment) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "Please review the auth boundary."})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{comment}");
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("Please review the auth boundary."), "{body}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_analysis_policy() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Policy snapshot").await;
    let (status, policy) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": true, "on_publish": false, "schedule_hours": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("on_save: true"), "{yaml}");

    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "save on"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, cleared) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/analysis-policy"),
            Some(json!({"on_save": false, "on_publish": true, "schedule_hours": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["analysis_policy"]["on_save"], true, "{model}");
    assert_eq!(model["analysis_policy"]["on_publish"], false, "{model}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_modeling_profile() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Profile snapshot").await;
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("name: sdl"), "{yaml}");

    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "sdl kit"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "web-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["profile"], "web-api", "{patched}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["profile"], "sdl", "{model}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_assets_and_data() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Inventory snapshot").await;
    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Customer records", "classification": "confidential"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Payment card", "sensitivity": "restricted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "inventory"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, later_asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Later cache"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{later_asset}");
    let (status, later_data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Later token"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{later_data}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, assets) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{assets}");
    let asset_names: Vec<_> = assets
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(asset_names, vec!["Customer records"], "{assets}");
    let (status, data_rows) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{data_rows}");
    let data_names: Vec<_> = data_rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(data_names, vec!["Payment card"], "{data_rows}");
    assert_eq!(data_rows[0]["sensitivity"], "restricted", "{data_rows}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_model_identity() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Identity snapshot").await;
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "baseline"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({
                "name": "Renamed model",
                "environment": "staging",
                "tags": ["later"]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["name"], "Renamed model", "{patched}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["name"], "Identity snapshot", "{model}");
    assert!(model["environment"].is_null(), "{model}");
    assert_eq!(model["tags_json"], "[]", "{model}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_architecture_lock() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Lock snapshot").await;
    let (status, unlocked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "unlocked"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{unlocked}");
    let unlocked_id = unlocked["id"].as_str().unwrap();
    let (status, locked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{locked}");
    assert_eq!(locked["architecture_locked"], true, "{locked}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{unlocked_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["architecture_locked"], false, "{model}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, locked_snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "locked"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{locked_snap}");
    let locked_id = locked_snap["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/unlock"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{locked_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["architecture_locked"], true, "{model}");
}

#[tokio::test]
async fn snapshot_restore_rolls_back_lifecycle_status() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Status snapshot").await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "draft"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let draft_id = draft["id"].as_str().unwrap();
    let (status, reviewed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "in_review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reviewed}");
    assert_eq!(reviewed["status"], "in_review", "{reviewed}");

    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{draft_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["status"], "draft", "{model}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "in_review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, review_snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "in review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review_snap}");
    let review_id = review_snap["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "draft"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{review_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (status, model) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{model}");
    assert_eq!(model["status"], "in_review", "{model}");
}

#[tokio::test]
async fn revision_compare_includes_assets_and_data() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Inventory compare").await;
    let (status, before) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "empty"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{before}");
    let from = before["revision_id"].as_str().unwrap();
    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Customer records", "classification": "confidential"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Payment card", "sensitivity": "restricted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let (status, after) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "inventory"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{after}");
    let to = after["revision_id"].as_str().unwrap();
    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    let assets = diff["assets"]["added"].as_array().expect("assets added");
    assert!(
        assets.iter().any(|row| row["label"] == "Customer records"),
        "{diff}"
    );
    let data_added = diff["data"]["added"].as_array().expect("data added");
    assert!(
        data_added.iter().any(|row| row["label"] == "Payment card"),
        "{diff}"
    );
}

#[tokio::test]
async fn technical_report_lists_assets_and_data() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Inventory report").await;
    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Customer records", "classification": "confidential"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Payment card", "sensitivity": "restricted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("### Assets"), "{body}");
    assert!(body.contains("Customer records"), "{body}");
    assert!(body.contains("confidential"), "{body}");
    assert!(body.contains("### Data"), "{body}");
    assert!(body.contains("Payment card"), "{body}");
    assert!(body.contains("restricted"), "{body}");
}

#[tokio::test]
async fn publish_refuses_validation_errors_and_allows_warnings() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Publish gate").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "client", "type": "external_entity", "name": "Client", "position": {"x": 40, "y": 80}},
                    {"id": "api", "type": "process", "name": "API", "position": {"x": 240, "y": 80}}
                ],
                "flows": [
                    {"id": "f1", "source_id": "client", "target_id": "api", "protocol": "HTTPS", "data_ids": ["missing-card"]}
                ]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    for next in ["in_review", "approved"] {
        let (status, model) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/transition"),
                Some(json!({"status": next})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{model}");
        assert_eq!(model["status"], next, "{model}");
    }
    let (status, blocked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blocked}");
    let message = blocked["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("UNKNOWN_DATA"), "{blocked}");
    let (status, still) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{still}");
    assert_eq!(still["status"], "approved", "{still}");

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, published) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(published["status"], "published", "{published}");
}

#[tokio::test]
async fn security_requirements_carry_the_threat_to_control_chain() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Requirement Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Requirement model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    // Nothing has been accepted yet, so the model has no requirements.
    let (status, empty) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/security-requirements"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty.as_array().unwrap().len(), 0, "{empty}");

    // Accepting a candidate records the threat, its control, and a draft requirement that says
    // what must be true.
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, rows) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/security-requirements"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    let draft = &rows.as_array().unwrap()[0];
    assert_eq!(draft["code"], "SR-001", "{rows}");
    assert_eq!(draft["status"], "draft", "{rows}");
    assert!(draft["threat_id"].is_string(), "{rows}");
    assert!(draft["control_implementation_id"].is_string(), "{rows}");
    assert!(
        !draft["statement"].as_str().unwrap_or("").is_empty(),
        "{rows}"
    );
    let requirement_id = draft["id"].as_str().unwrap();

    // A pass without evidence behind it is refused, exactly like a control verification.
    let (status, bare) = app
        .json(
            "POST",
            &format!("/api/v1/security-requirements/{requirement_id}/verify"),
            Some(json!({"result": "pass", "method": "security_test"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bare}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "A-user token against B-user record",
                "body": "403 returned",
                "related_type": "requirement",
                "related_id": requirement_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/security-requirements/{requirement_id}/verify"),
            Some(json!({
                "result": "pass",
                "method": "security_test",
                "procedure": "A用户Token + B用户ID → 403"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    assert_eq!(
        verified["verification_method"], "security_test",
        "{verified}"
    );

    // The technical report carries the requirement with its citation and how it was verified.
    let (status, technical) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{technical}");
    let body = technical["body"].as_str().unwrap_or("");
    assert!(body.contains("## Security Requirements"), "{body}");
    assert!(body.contains("SR-001"), "{body}");
    assert!(body.contains("security_test"), "{body}");

    // Coverage reports the chain, and the draft that just became verified is no longer the
    // unbacked case.
    let (status, coverage) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/requirements-coverage"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    assert_eq!(coverage["summary"]["requirements"], 1, "{coverage}");
    let row = &coverage["requirements"].as_array().unwrap()[0];
    assert_eq!(row["code"], "SR-001", "{coverage}");
    assert_eq!(row["has_control"], true, "{coverage}");
    assert!(row["evidence_count"].as_i64().unwrap() >= 1, "{coverage}");

    // An unknown verification method is rejected rather than quietly stored.
    let (status, bad_method) = app
        .json(
            "PATCH",
            &format!("/api/v1/security-requirements/{requirement_id}"),
            Some(json!({"verification_method": "vibes"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_method}");

    // Status=verified is evidence-backed and must go through the verify endpoint.
    let (status, bypass) = app
        .json(
            "PATCH",
            &format!("/api/v1/security-requirements/{requirement_id}"),
            Some(json!({"status": "verified"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bypass}");
    assert!(
        bypass["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("verification result"),
        "{bypass}"
    );

    // A manual requirement gets the next code in the series.
    let (status, manual) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/security-requirements"),
            Some(json!({
                "title": "Server-side ownership check",
                "statement": "The service must re-check ownership of every object id from the authenticated subject."
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{manual}");
    assert_eq!(manual["code"], "SR-002", "{manual}");
    assert_eq!(manual["status"], "draft", "{manual}");

    // Deleting is allowed, and the row is gone.
    let (status, _) = app
        .json(
            "DELETE",
            &format!(
                "/api/v1/security-requirements/{}",
                manual["id"].as_str().unwrap()
            ),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/security-requirements"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(after.as_array().unwrap().len(), 1, "{after}");
}

#[tokio::test]
async fn release_gate_answers_with_blockers_and_stops_publish() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Gate Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Gate model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    // A model with no risks and no findings passes the default policy.
    let (status, clean) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{clean}");
    assert_eq!(clean["allowed"], true, "{clean}");
    assert_eq!(clean["blockers"].as_array().unwrap().len(), 0, "{clean}");

    // Accepting a candidate records a formal risk, which the gate must then block on.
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
    let accept_id = cands.as_array().unwrap()[0]["id"].as_str().unwrap();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{accept_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, blocked) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{blocked}");
    assert_eq!(blocked["allowed"], false, "{blocked}");
    let codes: Vec<&str> = blocked["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|blocker| blocker["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"open_high_risk"), "{blocked}");

    // A stricter question gets a stricter answer without touching stored data.
    let (status, relaxed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate?fail_on_level=critical"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{relaxed}");
    let (status, nonsense) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate?fail_on_level=super-high"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{nonsense}");

    // Publishing is where the gate actually stops a release.
    for next in ["in_review", "approved"] {
        let (status, step) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/transition"),
                Some(json!({"status": next})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{step}");
    }
    let (status, refused) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let message = refused["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("release gate"), "{refused}");
    assert!(message.contains("open_high_risk"), "{refused}");
}

#[tokio::test]
async fn approval_needs_its_own_authority_and_is_recorded() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // A project member can write a model but not approve it, so approving is not something the
    // drafter can do on their own.
    let (_, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "member@example.com",
                "password": "password123",
                "display_name": "Member",
                "role": "member"
            })),
            Some(&token),
        )
        .await;
    assert!(invited["id"].is_string());
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "member@example.com", "password": "password123"})),
            None,
        )
        .await;
    let member_token = login["token"].as_str().unwrap().to_string();

    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Approval Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Approval model"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    let (status, submitted) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "in_review"})),
            Some(&member_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");
    let (status, refused) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "approved"})),
            Some(&member_token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a member must not approve: {refused}"
    );

    let (status, approved) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "approved"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "approved", "{approved}");
    assert!(
        approved["approved_by"].is_string(),
        "the approver must be recorded: {approved}"
    );
    assert!(
        approved["approved_at"].is_string(),
        "the approval time must be recorded: {approved}"
    );
}

#[tokio::test]
async fn remodel_signals_report_what_changed_since_the_last_analysis() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Remodel Project"})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Remodel model", "profile": "web-api"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();

    // Before any analysis there is no baseline, so nothing is reported as drift.
    let (status, fresh) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remodel-signals"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    assert_eq!(fresh["signals"].as_array().unwrap().len(), 0, "{fresh}");

    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (status, baseline) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remodel-signals"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{baseline}");
    assert_eq!(
        baseline["signals"].as_array().unwrap().len(),
        0,
        "an unchanged model is not stale: {baseline}"
    );

    // A new credential is one of the changes the flow says require modelling again.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Deploy key", "asset_class": "credential", "confidentiality": "high"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, drifted) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remodel-signals"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{drifted}");
    let kinds: Vec<&str> = drifted["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|signal| signal["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"new_credential"), "{drifted}");
}

#[tokio::test]
async fn revision_compare_includes_review_records() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Review compare").await;
    let (status, before) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "empty"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{before}");
    let from = before["revision_id"].as_str().unwrap();
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Review compare risk", "breakdown": dread(4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, comment) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "Compare this review note"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{comment}");
    let (status, reference) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "risk",
                "related_id": risk_id,
                "title": "Vendor questionnaire",
                "url": "https://example.com/vendor-questionnaire"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reference}");
    let (status, exception) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "Trusted partner gateway"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{exception}");
    let (status, after) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "reviewed"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{after}");
    let to = after["revision_id"].as_str().unwrap();
    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    let comments = diff["comments"]["added"]
        .as_array()
        .expect("comments added");
    assert!(
        comments
            .iter()
            .any(|row| row["label"] == "Compare this review note"),
        "{diff}"
    );
    let references = diff["references"]["added"]
        .as_array()
        .expect("references added");
    assert!(
        references
            .iter()
            .any(|row| row["label"] == "Vendor questionnaire"),
        "{diff}"
    );
    let exceptions = diff["rule_exceptions"]["added"]
        .as_array()
        .expect("exceptions added");
    assert!(
        exceptions
            .iter()
            .any(|row| row["label"] == "stride.spoofing-unauthenticated-entry"),
        "{diff}"
    );
}

#[tokio::test]
async fn revision_compare_includes_treatments_and_verifications() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Treatment compare").await;
    let (status, before) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "empty"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{before}");
    let from = before["revision_id"].as_str().unwrap();
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Gateway exposure", "breakdown": dread(7)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, treated) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "mitigate", "notes": "Ticket SEC-42"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treated}");
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "authentication-required"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap();
    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "fail", "notes": "Auth still optional"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    let (status, after) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "treated"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{after}");
    let to = after["revision_id"].as_str().unwrap();
    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    let treatments = diff["treatments"]["added"]
        .as_array()
        .expect("treatments added");
    assert!(
        treatments
            .iter()
            .any(|row| { row["label"] == "Ticket SEC-42" && row["open_id"] == risk_id }),
        "{diff}"
    );
    let verifications = diff["verifications"]["added"]
        .as_array()
        .expect("verifications added");
    assert!(
        verifications
            .iter()
            .any(|row| { row["label"] == "Auth still optional" && row["open_id"] == control_id }),
        "{diff}"
    );
}

#[tokio::test]
async fn controls_inbox_lists_unverified_implementations() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Control inbox").await;
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "authentication-required"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap();
    let (status, inbox) = app
        .json("GET", "/api/v1/controls", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    let rows = inbox.as_array().expect("controls inbox");
    assert!(
        rows.iter().any(|row| {
            row["id"] == control_id
                && row["control_id"] == "authentication-required"
                && row["status"] == "not_implemented"
                && row["model_name"] == "Control inbox"
        }),
        "{inbox}"
    );
    let (status, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{dash}");
    assert!(dash["open_controls"].as_i64().unwrap_or(0) >= 1, "{dash}");

    // `verified` claims a check happened, and the check is what requires evidence, so it cannot
    // be recorded as a bare status change.
    let (status, refused) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "verified"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Control check",
                "body": "reviewed the gateway configuration",
                "related_type": "control",
                "related_id": control_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({
                "result": "pass",
                "method": "code_review",
                "procedure": "Read the gateway config and the rate-limit rule"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    let (status, inbox) = app
        .json("GET", "/api/v1/controls", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    assert!(
        !inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == control_id),
        "{inbox}"
    );

    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "not_applicable"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, inbox) = app
        .json("GET", "/api/v1/controls", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    assert!(
        !inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == control_id),
        "{inbox}"
    );

    let (status, _) = app
        .json(
            "PATCH",
            &format!("/api/v1/controls/{control_id}"),
            Some(json!({"status": "failed"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, inbox) = app
        .json("GET", "/api/v1/controls", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{inbox}");
    assert!(
        inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == control_id && row["status"] == "failed"),
        "{inbox}"
    );
}

#[tokio::test]
async fn revision_compare_includes_evidence() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Evidence compare").await;
    let (status, before) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "empty"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{before}");
    let from = before["revision_id"].as_str().unwrap();
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Packet capture",
                "body": "Unauthenticated call from the internet"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let (status, after) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "noted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{after}");
    let to = after["revision_id"].as_str().unwrap();
    let (status, diff) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/diff?from={from}&to={to}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    let rows = diff["evidence"]["added"]
        .as_array()
        .expect("evidence added");
    assert!(
        rows.iter().any(|row| row["label"] == "Packet capture"),
        "{diff}"
    );
}

#[tokio::test]
async fn search_finds_risks_and_controls() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search risks").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Gateway exposure", "breakdown": dread(7)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "authentication-required", "notes": "Edge login"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap();

    let (status, found) = app
        .json("GET", "/api/v1/search?q=gateway", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "risk"
                && hit["id"] == risk_id
                && hit["title"] == "Gateway exposure"
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=risks&selected={risk_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=authentication-required",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "control"
                && hit["id"] == control_id
                && hit["title"] == "authentication-required"
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=controls&selected={control_id}"))
        }),
        "{found}"
    );
}

#[tokio::test]
async fn technical_report_lists_findings() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Finding report").await;
    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("## Findings"), "{body}");
    assert!(
        body.contains("js/sql-injection: Query built from user input. — high, open, source sarif"),
        "{body}"
    );
}

#[tokio::test]
async fn executive_report_lists_findings() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Executive findings").await;
    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("## Findings"), "{body}");
    assert!(
        body.contains("js/sql-injection: Query built from user input. — high, open, source sarif"),
        "{body}"
    );
}

#[tokio::test]
async fn search_finds_pending_candidates_and_drops_accepted() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search candidates").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(json!({
                "elements": [
                    {"id": "user", "type": "external_entity", "name": "User", "position": {"x": 40, "y": 80}},
                    {"id": "api", "type": "process", "name": "API", "position": {"x": 240, "y": 80}}
                ],
                "flows": [{
                    "id": "login",
                    "source_id": "user",
                    "target_id": "api",
                    "protocol": "HTTPS",
                    "authentication": {"required": false}
                }],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, analyzed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{analyzed}");
    let (status, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{candidates}");
    let candidate = candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule_id"] == "stride.spoofing-unauthenticated-entry")
        .expect("spoofing candidate");
    let candidate_id = candidate["id"].as_str().unwrap();

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=unauthenticated-entry",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "candidate"
                && hit["id"] == candidate_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=candidates&selected={candidate_id}"))
        }),
        "{found}"
    );

    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{candidate_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=unauthenticated-entry",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        !found["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["id"] == candidate_id),
        "{found}"
    );
}

#[tokio::test]
async fn audit_lists_filter_by_action_and_resource() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Audit filter").await;
    let (status, locked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/lock"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{locked}");

    let (status, rows) = app
        .json(
            "GET",
            &format!(
                "/api/v1/threat-models/{model_id}/audit?action=lock&resource_type=threat_model"
            ),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert!(
        rows.as_array().unwrap().iter().any(|row| {
            row["action"] == "lock"
                && row["resource_type"] == "threat_model"
                && row["resource_id"] == model_id
        }),
        "{rows}"
    );

    let (status, rows) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/audit?action=unlock"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert!(rows.as_array().unwrap().is_empty(), "{rows}");

    let (status, rows) = app
        .json(
            "GET",
            "/api/v1/audit-events?action=lock&resource_type=threat_model",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .any(|row| row["action"] == "lock" && row["resource_id"] == model_id),
        "{rows}"
    );
}

#[tokio::test]
async fn search_opens_the_matching_threat_and_finding() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search records").await;
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-rate-limit"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap();
    let sarif = include_str!("fixtures/sarif-min.json");
    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, findings) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{findings}");
    let finding_id = findings.as_array().unwrap()[0]["id"].as_str().unwrap();

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=rate%20limiting",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "threat"
                && hit["id"] == threat_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=threats&selected={threat_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json("GET", "/api/v1/search?q=sql-injection", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "finding"
                && hit["id"] == finding_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=findings&selected={finding_id}"))
        }),
        "{found}"
    );
}

#[tokio::test]
async fn search_opens_scenarios_remediation_and_inventory() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search work").await;
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"library_id": "missing-rate-limit"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap();
    let (status, scenario) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            Some(json!({
                "threat_id": threat_id,
                "title": "Token replay at the edge",
                "actor": "outsider"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scenario}");
    let scenario_id = scenario["id"].as_str().unwrap();
    let (status, asset) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            Some(json!({"name": "Ledger vault", "classification": "restricted"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asset}");
    let asset_id = asset["id"].as_str().unwrap();
    let (status, data) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/data-objects"),
            Some(json!({"name": "Session token store", "sensitivity": "high"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let data_id = data["id"].as_str().unwrap();

    let (status, tasks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/remediation"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    let task_id = tasks
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["title"]
                .as_str()
                .unwrap_or("")
                .contains("Missing Rate Limiting")
        })
        .expect("library remediation")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, found) = app
        .json("GET", "/api/v1/search?q=token%20replay", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "scenario"
                && hit["id"] == scenario_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=scenarios&selected={scenario_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=remediate%20missing",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "remediation"
                && hit["id"] == task_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=remediation&selected={task_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json("GET", "/api/v1/search?q=ledger%20vault", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "asset"
                && hit["id"] == asset_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=assets&selected={asset_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=session%20token",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "data"
                && hit["id"] == data_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=assets&selected={data_id}"))
        }),
        "{found}"
    );
}

#[tokio::test]
async fn search_opens_matching_evidence() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search evidence").await;
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Packet capture of spoofed login",
                "body": "{\"text\":\"Observed replayed session cookie on the edge\"}"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let evidence_id = evidence["id"].as_str().unwrap();

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=packet%20capture",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "evidence"
                && hit["id"] == evidence_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=evidence&selected={evidence_id}"))
        }),
        "{found}"
    );
}

#[tokio::test]
async fn search_opens_matching_comment_and_reference() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search review").await;
    let (status, comment) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/comments"),
            Some(json!({"body": "Reviewer note about token replay"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{comment}");
    let comment_id = comment["id"].as_str().unwrap();
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Residual vendor risk", "breakdown": dread(4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap();
    let (status, reference) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/references"),
            Some(json!({
                "related_type": "risk",
                "related_id": risk_id,
                "title": "Vendor questionnaire packet",
                "url": "https://example.com/vendor-questionnaire"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reference}");
    let reference_id = reference["id"].as_str().unwrap();

    let (status, found) = app
        .json("GET", "/api/v1/search?q=token%20replay", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "comment"
                && hit["id"] == comment_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=activity&selected={comment_id}"))
        }),
        "{found}"
    );

    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=vendor%20questionnaire",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "reference"
                && hit["id"] == reference_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=evidence&selected={reference_id}"))
        }),
        "{found}"
    );
}

#[tokio::test]
async fn stored_report_reopens_only_for_model_readers() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Report reopen").await;
    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let report_id = created["id"].as_str().unwrap();
    let body = created["body"].as_str().unwrap().to_string();
    assert!(body.contains("## Findings"), "{body}");

    let (status, stored) = app
        .json(
            "GET",
            &format!("/api/v1/reports/{report_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["body"].as_str().unwrap(), body);

    let (status, role) = app
        .json(
            "POST",
            "/api/v1/roles",
            Some(json!({"name": "report-none", "permissions": []})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let (status, invited) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "report-none@example.com",
                "password": "password123",
                "display_name": "No report",
                "role": "report-none"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invited}");
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "report-none@example.com", "password": "password123"})),
            None,
        )
        .await;
    let narrow = login["token"].as_str().unwrap();
    let (status, denied) = app
        .json(
            "GET",
            &format!("/api/v1/reports/{report_id}"),
            None,
            Some(narrow),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
}

#[tokio::test]
async fn search_opens_matching_rule_exception() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search exception").await;
    let (status, created) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
            Some(json!({
                "rule_id": "stride.spoofing-unauthenticated-entry",
                "reason": "Trusted partner gateway may skip spoofing"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let exception_id = created["id"].as_str().unwrap();
    let (status, found) = app
        .json(
            "GET",
            "/api/v1/search?q=trusted%20partner%20gateway",
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert!(
        found["hits"].as_array().unwrap().iter().any(|hit| {
            hit["kind"] == "exception"
                && hit["id"] == exception_id
                && hit["href"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("tab=candidates&selected={exception_id}"))
        }),
        "{found}"
    );
}

/// Current unix seconds, matching how the server derives the TOTP step.
fn mfa_unix_now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap()
}

#[tokio::test]
async fn mfa_enrolment_issues_a_challenge_and_recovery_codes_are_single_use() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    let (status, body) = app
        .json("GET", "/api/v1/auth/mfa", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["available"], true, "{body}");
    assert_eq!(body["enabled"], false, "{body}");

    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/enroll",
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret = body["secret"].as_str().unwrap().to_string();
    assert!(
        body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/"),
        "{body}"
    );

    // The shared secret is encrypted at rest, so it must not appear verbatim in the database.
    let stored: String = threat_forge::sql_scalar!("SELECT secret_enc FROM user_mfa")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(!stored.contains(&secret), "{stored}");

    // A wrong code must not confirm enrolment.
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/confirm",
            Some(json!({"code": "000000"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, status_body) = app
        .json("GET", "/api/v1/auth/mfa", None, Some(&token))
        .await;
    assert_eq!(status_body["enabled"], false, "{status_body}");

    // Confirming with a live code enables MFA and returns the recovery codes once.
    let code = threat_forge::mfa::code_at(&secret, mfa_unix_now()).unwrap();
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/confirm",
            Some(json!({"code": code})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let recovery = body["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(recovery.len(), 10, "{body}");
    let recovery_code = recovery[0].as_str().unwrap().to_string();

    // Password login now returns a challenge instead of a session.
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert!(body.get("token").is_none(), "{body}");

    // The live TOTP code completes the challenge and yields a usable session.
    let challenge = body["challenge"].as_str().unwrap().to_string();
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/verify",
            Some(json!({"challenge": challenge, "code": "000000"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let code = threat_forge::mfa::code_at(&secret, mfa_unix_now()).unwrap();
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/verify",
            Some(json!({"challenge": challenge, "code": code})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = body["token"].as_str().unwrap().to_string();
    let (status, _) = app
        .json("GET", "/api/v1/auth/me", None, Some(&session))
        .await;
    assert_eq!(status, StatusCode::OK);
    // The challenge is single use.
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/verify",
            Some(json!({"challenge": challenge, "code": code})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A recovery code also completes a challenge, and is then spent.
    let (_, body) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "password123"})),
            None,
        )
        .await;
    let challenge = body["challenge"].as_str().unwrap().to_string();
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/verify",
            Some(json!({"challenge": challenge, "code": recovery_code})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (_, body) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "password123"})),
            None,
        )
        .await;
    let challenge = body["challenge"].as_str().unwrap().to_string();
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/verify",
            Some(json!({"challenge": challenge, "code": recovery_code})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, body) = app
        .json("GET", "/api/v1/auth/mfa", None, Some(&token))
        .await;
    assert_eq!(body["recovery_codes_remaining"], 9, "{body}");

    // Disable needs the password first...
    let (status, _) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/disable",
            Some(json!({"password": "not-the-password", "code": recovery[1]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // ...and a valid code.
    let code = threat_forge::mfa::code_at(&secret, mfa_unix_now()).unwrap();
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/disable",
            Some(json!({"password": "password123", "code": code})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (_, body) = app
        .json("GET", "/api/v1/auth/mfa", None, Some(&token))
        .await;
    assert_eq!(body["enabled"], false, "{body}");
    assert_eq!(body["recovery_codes_remaining"], 0, "{body}");

    // With MFA off, password login issues a session directly again.
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["token"].is_string(), "{body}");
}

#[tokio::test]
async fn mfa_enrolment_fails_closed_without_an_encryption_key() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("mfa.db")).await.unwrap();
    let mut app = TestApp {
        _dir: dir,
        router: api::router(AppState::new(
            pool.clone(),
            AppConfig {
                bind: "127.0.0.1:0".into(),
                data_dir: std::path::PathBuf::from("."),
                database_url: String::new(),
                db_max_connections: 8,
                dev: false,
                session_ttl_hours: 12,
                mfa_encryption_key: None,
            },
        )),
        token: String::new(),
        pool,
    };
    app.setup().await;
    let token = app.token.clone();

    let (status, body) = app
        .json("GET", "/api/v1/auth/mfa", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["available"], false, "{body}");

    // Enrolment is refused rather than storing a plaintext secret.
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/mfa/enroll",
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("THREAT_FORGE_ENCRYPTION_KEY"),
        "{body}"
    );

    // The password path keeps working; there is just no second factor to offer.
    let (status, body) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "owner@example.com", "password": "password123"})),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["token"].is_string(), "{body}");
}

#[tokio::test]
async fn sarif_export_round_trips_and_drops_terminal_findings() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "SARIF export").await;
    let sarif = include_str!("fixtures/sarif-min.json");

    let (status, imported) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": sarif })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(imported["imported"], 1, "{imported}");

    let (status, headers, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings/export"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/sarif+json")
    );
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "Threat Forge");
    assert_eq!(doc["runs"][0]["properties"]["modelId"], model_id.as_str());

    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{doc}");
    assert_eq!(results[0]["ruleId"], "js/sql-injection");
    assert_eq!(results[0]["level"], "error", "{doc}");
    assert_eq!(results[0]["properties"]["status"], "open");
    assert!(results[0]["partialFingerprints"]["threatForgeFinding/v1"].is_string());

    // Re-importing the export recomputes the same fingerprint, so nothing is duplicated.
    let (status, replay) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/findings/import"),
            Some(json!({ "content": doc.to_string() })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["imported"], 0, "{replay}");
    assert_eq!(replay["skipped"], 1, "{replay}");

    // A terminal finding drops out of the log so a scanner closes the alert it opened.
    let (_, findings) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings"),
            None,
            Some(&token),
        )
        .await;
    let finding_id = findings[0]["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/findings/{finding_id}"),
            Some(json!({ "status": "closed" })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");

    let (_, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/findings/export"),
            Some(&token),
        )
        .await;
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        doc["runs"][0]["results"].as_array().unwrap().is_empty(),
        "{doc}"
    );

    // The endpoint is part of the published contract, not just a live route.
    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        spec.to_string()
            .contains("/api/v1/threat-models/{id}/findings/export"),
        "{spec}"
    );
}

#[tokio::test]
async fn report_pdf_renders_from_stored_markdown_and_html() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "PDF report").await;

    let mut first_report_id = String::new();
    for format in ["markdown", "html"] {
        let (status, report) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/reports"),
                Some(json!({ "kind": "technical", "format": format })),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["format"], format, "{report}");
        let report_id = report["id"].as_str().unwrap().to_string();
        if first_report_id.is_empty() {
            first_report_id = report_id.clone();
        }

        let (status, headers, bytes) = app
            .bytes(
                "GET",
                &format!("/api/v1/reports/{report_id}/pdf"),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/pdf")
        );
        let disposition = headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(disposition.contains(".pdf"), "{disposition}");
        assert!(
            bytes.starts_with(b"%PDF-"),
            "missing PDF header for {format}"
        );
        assert!(
            bytes.windows(5).any(|window| window == b"%%EOF"),
            "missing PDF trailer for {format}"
        );
        assert!(
            bytes.len() > 1_000,
            "pdf looks empty for {format}: {} bytes",
            bytes.len()
        );
    }

    // A report belongs to one organization; another tenant must not be able to download it.
    let mut other = TestApp::spawn().await;
    other.setup().await;
    let other_token = other.token.clone();
    let (status, _) = other
        .json(
            "GET",
            &format!("/api/v1/reports/{first_report_id}/pdf"),
            None,
            Some(&other_token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The endpoint is part of the published contract, not just a live route.
    let (status, spec) = app.json("GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        spec.to_string().contains("/api/v1/reports/{id}/pdf"),
        "{spec}"
    );
}

/// Import the example, analyze it, and accept every candidate so the model has the full chain:
/// threat -> scenario -> risk -> finding -> remediation, plus control implementations and evidence.
async fn accept_every_candidate(app: &TestApp, token: &str) -> String {
    let model_id = seed_project_model(app, token, "Lifecycle").await;
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(token, &model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(token),
        )
        .await;
    for candidate in candidates.as_array().unwrap() {
        let id = candidate["id"].as_str().unwrap();
        let (status, body) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{id}/accept"),
                Some(json!({})),
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    model_id
}

async fn first_id(app: &TestApp, token: &str, path: &str) -> String {
    let (status, rows) = app.json("GET", path, None, Some(token)).await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    rows.as_array()
        .unwrap()
        .first()
        .unwrap_or_else(|| panic!("no rows at {path}"))
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_string()
}

/// Pick the row whose `key` column equals `value`. List order is not a relationship, so tests that
/// need a threat's own scenario/risk/finding/control must select by foreign key.
async fn row_where(app: &TestApp, token: &str, path: &str, key: &str, value: &str) -> Value {
    let (status, rows) = app.json("GET", path, None, Some(token)).await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row[key] == value)
        .unwrap_or_else(|| panic!("no row at {path} with {key}={value}"))
        .clone()
}

#[tokio::test]
async fn record_lifecycle_enforces_reference_guards_then_cascades() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = accept_every_candidate(&app, &token).await;

    let threats_path = format!("/api/v1/threat-models/{model_id}/threats");
    let scenarios_path = format!("/api/v1/threat-models/{model_id}/scenarios");
    let risks_path = format!("/api/v1/threat-models/{model_id}/risks");
    let controls_path = format!("/api/v1/threat-models/{model_id}/controls");
    let findings_path = format!("/api/v1/threat-models/{model_id}/findings");
    let remediation_path = format!("/api/v1/threat-models/{model_id}/remediation");

    // Follow one accepted candidate's whole chain by foreign key rather than by list position.
    let threat_id = first_id(&app, &token, &threats_path).await;
    let scenario_id = row_where(&app, &token, &scenarios_path, "threat_id", &threat_id).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let risk_id = row_where(&app, &token, &risks_path, "threat_id", &threat_id).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let control_id = row_where(&app, &token, &controls_path, "threat_id", &threat_id).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let finding_id = row_where(&app, &token, &findings_path, "threat_id", &threat_id).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A threat that still anchors risks, findings, or controls is refused, and the error names
    // every blocker so the analyst knows what to clear first.
    let (status, blocked) = app
        .json(
            "DELETE",
            &format!("/api/v1/threats/{threat_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
    let message = blocked["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("risk"), "{blocked}");
    assert!(message.contains("finding"), "{blocked}");
    assert!(message.contains("control"), "{blocked}");
    let (_, still_there) = app.json("GET", &threats_path, None, Some(&token)).await;
    assert!(still_there
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == threat_id.as_str()));

    // A scenario holding a risk is refused too.
    let (status, blocked) = app
        .json(
            "DELETE",
            &format!("/api/v1/scenarios/{scenario_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
    assert!(
        blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("risk"),
        "{blocked}"
    );

    // A risk is removable: its treatment history goes with it and the finding survives with the
    // link cleared.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "mitigate", "notes": "SEC-42"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/risks/{risk_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, risks) = app.json("GET", &risks_path, None, Some(&token)).await;
    assert!(!risks
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == risk_id.as_str()));
    let treatments: i64 =
        threat_forge::sql_scalar!("SELECT COUNT(*) FROM risk_treatments WHERE risk_id=?")
            .bind(&risk_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(treatments, 0, "treatment history must not outlive its risk");
    let (_, findings) = app.json("GET", &findings_path, None, Some(&token)).await;
    let finding = findings
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == finding_id.as_str())
        .expect("the finding outlives the risk");
    assert!(finding["risk_id"].is_null(), "{finding}");
    assert_eq!(
        finding["threat_id"],
        threat_id.as_str(),
        "the threat link is untouched by the risk removal: {finding}"
    );

    // With the risk gone the scenario is free to go.
    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/scenarios/{scenario_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // A finding takes its remediation tasks with it.
    let (_, before) = app.json("GET", &remediation_path, None, Some(&token)).await;
    let tasks_before = before.as_array().unwrap().len();
    assert!(tasks_before > 0, "{before}");
    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/findings/{finding_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, after) = app.json("GET", &remediation_path, None, Some(&token)).await;
    assert!(
        !after
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["finding_id"] == finding_id.as_str()),
        "remediation tasks are finding-backed and must be removed with it: {after}"
    );

    // A control takes its verification history and threat links with it.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "fail", "notes": "not implemented yet"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/controls/{control_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let verifications: i64 =
        threat_forge::sql_scalar!("SELECT COUNT(*) FROM verifications WHERE implementation_id=?")
            .bind(&control_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(verifications, 0);

    // Nothing references the threat now, so it deletes and takes its scenarios with it.
    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/threats/{threat_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, threats) = app.json("GET", &threats_path, None, Some(&token)).await;
    assert!(!threats
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == threat_id.as_str()));

    // Every removal is an immutable audit event.
    let (_, events) = app
        .json("GET", "/api/v1/audit-events", None, Some(&token))
        .await;
    for action in ["threat", "threat_scenario", "risk", "finding", "control"] {
        assert!(
            events
                .as_array()
                .unwrap()
                .iter()
                .any(|event| { event["action"] == "delete" && event["resource_type"] == action }),
            "no delete audit event for {action}: {events}"
        );
    }
}

#[tokio::test]
async fn evidence_delete_clears_file_bytes_but_never_unbacks_a_passed_verification() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = accept_every_candidate(&app, &token).await;
    let control_id = first_id(
        &app,
        &token,
        &format!("/api/v1/threat-models/{model_id}/controls"),
    )
    .await;

    // A file attached to the control satisfies the catalog's evidence requirement.
    let payload = b"login challenge screenshot";
    let (status, uploaded) = app
        .multipart(
            &format!("/api/v1/threat-models/{model_id}/evidence/upload"),
            Some(&token),
            &[
                ("title", "IdP challenge"),
                ("related_type", "control"),
                ("related_id", &control_id),
            ],
            Some(("file", "challenge.txt", payload)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let evidence_id = uploaded["id"].as_str().unwrap().to_string();
    let storage_ref = uploaded["storage_ref"].as_str().unwrap().to_string();
    let on_disk = app._dir.path().join("attachments").join(&storage_ref);
    assert!(
        on_disk.is_file(),
        "upload should have written {}",
        on_disk.display()
    );

    // While it is the only evidence behind a pass, removing it is refused and names the control.
    let (status, passed) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "pass", "notes": "challenge captured"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{passed}");
    let (status, blocked) = app
        .json(
            "DELETE",
            &format!("/api/v1/evidence/{evidence_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
    let message = blocked["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("last evidence"), "{blocked}");
    assert!(
        message.contains(&control_id) || message.contains("control"),
        "{blocked}"
    );
    assert!(
        on_disk.is_file(),
        "a refused delete must not touch the file"
    );

    // A second evidence record frees the first: the pass no longer rests on one row.
    let (status, second) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "IdP policy",
                "body": "policy excerpt",
                "related_type": "control",
                "related_id": control_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");

    let (status, body) = app
        .json(
            "DELETE",
            &format!("/api/v1/evidence/{evidence_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // The row, the storage metadata, and the bytes on disk all go.
    let rows: i64 = threat_forge::sql_scalar!("SELECT COUNT(*) FROM evidence WHERE id=?")
        .bind(&evidence_id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    let objects: i64 =
        threat_forge::sql_scalar!("SELECT COUNT(*) FROM storage_objects WHERE path=?")
            .bind(&storage_ref)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(objects, 0, "the storage row must not be left orphaned");
    assert!(
        !on_disk.exists(),
        "the file bytes must be removed with the row"
    );

    // Another organization cannot delete this model's evidence.
    let mut other = TestApp::spawn().await;
    other.setup().await;
    let other_token = other.token.clone();
    let (status, _) = other
        .json(
            "DELETE",
            &format!("/api/v1/evidence/{}", second["id"].as_str().unwrap()),
            None,
            Some(&other_token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn manual_threat_authoring_records_only_the_threat() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Manual threats").await;
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, &model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");

    let threats_path = format!("/api/v1/threat-models/{model_id}/threats");
    let (status, created) = app
        .json(
            "POST",
            &threats_path,
            Some(json!({
                "title": "Operator can replay a captured webhook",
                "description": "Design review: the shared secret is not rotated per tenant.",
                "severity": "high",
                "stride": "spoofing",
                "confidence": 0.6,
                "taxonomy": [{"scheme": "CWE", "key": "CWE-306"}],
                "affected_element_ids": ["api"]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["generated_by"], "manual", "{created}");
    assert_eq!(created["severity"], "high", "{created}");
    assert_eq!(created["stride"], "spoofing", "{created}");
    assert_eq!(created["status"], "open", "{created}");
    assert!(created["library_id"].is_null(), "{created}");
    assert!(created["candidate_id"].is_null(), "{created}");
    assert!(created["confidence"].as_f64().unwrap() > 0.5, "{created}");
    let affected: Vec<String> =
        serde_json::from_str(created["affected_element_ids_json"].as_str().unwrap()).unwrap();
    assert_eq!(affected, vec!["api".to_string()]);
    let taxonomy: Vec<Value> =
        serde_json::from_str(created["taxonomy_json"].as_str().unwrap()).unwrap();
    assert_eq!(taxonomy.len(), 1, "{created}");
    assert_eq!(taxonomy[0]["key"], "CWE-306");
    let threat_id = created["id"].as_str().unwrap().to_string();

    // A hand-written threat must not fabricate a scenario, risk, finding, remediation, or evidence.
    for (path, label) in [
        (
            format!("/api/v1/threat-models/{model_id}/scenarios"),
            "scenario",
        ),
        (format!("/api/v1/threat-models/{model_id}/risks"), "risk"),
        (
            format!("/api/v1/threat-models/{model_id}/findings"),
            "finding",
        ),
        (
            format!("/api/v1/threat-models/{model_id}/remediation"),
            "remediation task",
        ),
    ] {
        let (_, rows) = app.json("GET", &path, None, Some(&token)).await;
        assert!(
            rows.as_array().unwrap().is_empty(),
            "manual authoring invented a {label}: {rows}"
        );
    }
    let (_, evidence) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        evidence.as_array().unwrap().is_empty(),
        "manual authoring invented evidence: {evidence}"
    );

    // The report states the origin instead of implying a rule fired.
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap();
    assert!(
        body.contains("Operator can replay a captured webhook")
            && body.contains("recorded manually"),
        "{body}"
    );

    for (bad, reason) in [
        (json!({"severity": "high"}), "a title is required"),
        (json!({"title": "   "}), "a blank title is rejected"),
        (
            json!({"title": "x", "severity": "catastrophic"}),
            "severity is validated",
        ),
        (
            json!({"title": "x", "confidence": 1.5}),
            "confidence is bounded",
        ),
        (
            json!({"title": "x", "taxonomy": [{"scheme": "CWE", "key": "CWE-999999"}]}),
            "taxonomy is validated against the catalog",
        ),
        (
            json!({"title": "x", "affected_element_ids": ["not-on-this-model"]}),
            "affected elements must exist on the model",
        ),
    ] {
        let (status, body) = app
            .json("POST", &threats_path, Some(bad.clone()), Some(&token))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}: {body}");
    }

    // The library path still instantiates a catalog item and its chain.
    let (status, from_library) = app
        .json(
            "POST",
            &threats_path,
            Some(json!({"library_id": "missing-mtls"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{from_library}");
    assert_eq!(from_library["generated_by"], "library");
    let (_, scenarios) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/scenarios"),
            None,
            Some(&token),
        )
        .await;
    assert!(
        scenarios
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["threat_id"] == from_library["id"]),
        "library instantiation still creates its first scenario"
    );

    // Creating a hand-written threat is audited as such.
    let (_, events) = app
        .json("GET", "/api/v1/audit-events", None, Some(&token))
        .await;
    assert!(
        events.as_array().unwrap().iter().any(|event| {
            event["action"] == "create_manual"
                && event["resource_type"] == "threat"
                && event["resource_id"] == threat_id.as_str()
        }),
        "{events}"
    );

    // Another organization cannot record a threat on this model.
    let mut other = TestApp::spawn().await;
    other.setup().await;
    let other_token = other.token.clone();
    let (status, _) = other
        .json(
            "POST",
            &threats_path,
            Some(json!({"title": "cross tenant"})),
            Some(&other_token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn teams_are_a_roster_and_membership_grants_nothing() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let owner_token = app.token.clone();
    let model_id = seed_project_model(&app, &owner_token, "Teams").await;

    // A read-only colleague, whose limits we will re-check after adding them to a team.
    let (_, viewer) = app
        .json(
            "POST",
            "/api/v1/users",
            Some(json!({
                "email": "viewer@example.com",
                "password": "password123",
                "display_name": "Viewer",
                "role": "viewer"
            })),
            Some(&owner_token),
        )
        .await;
    let viewer_id = viewer["id"].as_str().unwrap().to_string();
    let (_, login) = app
        .json(
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email": "viewer@example.com", "password": "password123"})),
            None,
        )
        .await;
    let viewer_token = login["token"].as_str().unwrap().to_string();

    let lock_path = format!("/api/v1/threat-models/{model_id}/lock");
    let (status, _) = app
        .json("POST", &lock_path, None, Some(&viewer_token))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a viewer cannot lock a model"
    );

    let (status, team) = app
        .json(
            "POST",
            "/api/v1/teams",
            Some(json!({"name": "Security"})),
            Some(&owner_token),
        )
        .await;
    assert!(status.is_success(), "{team}");
    let team_id = team["id"].as_str().unwrap().to_string();
    let members_path = format!("/api/v1/teams/{team_id}/members");

    let (status, members) = app
        .json("GET", &members_path, None, Some(&owner_token))
        .await;
    assert_eq!(status, StatusCode::OK, "{members}");
    assert!(members.as_array().unwrap().is_empty(), "{members}");

    let (status, added) = app
        .json(
            "POST",
            &members_path,
            Some(json!({"user_id": viewer_id})),
            Some(&owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["user_id"], viewer_id.as_str());
    assert_eq!(added["email"], "viewer@example.com");
    // A roster entry carries no role: joining a team is not a grant.
    assert!(added.get("role_id").is_none(), "{added}");
    assert!(added.get("role_name").is_none(), "{added}");

    let (_, members) = app
        .json("GET", &members_path, None, Some(&owner_token))
        .await;
    assert_eq!(members.as_array().unwrap().len(), 1, "{members}");

    // Re-adding the same person is idempotent, not an error and not a duplicate.
    let (status, _) = app
        .json(
            "POST",
            &members_path,
            Some(json!({"user_id": viewer_id})),
            Some(&owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, members) = app
        .json("GET", &members_path, None, Some(&owner_token))
        .await;
    assert_eq!(members.as_array().unwrap().len(), 1, "{members}");

    // The whole point of the design: membership changed nothing about what the viewer may do.
    let (status, _) = app
        .json("POST", &lock_path, None, Some(&viewer_token))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "team membership must not grant permissions"
    );
    // Managing a roster is an administrative act, not something a member may do.
    let (status, _) = app
        .json("GET", &members_path, None, Some(&viewer_token))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = app
        .json(
            "DELETE",
            &format!("{members_path}/{viewer_id}"),
            None,
            Some(&owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, members) = app
        .json("GET", &members_path, None, Some(&owner_token))
        .await;
    assert!(members.as_array().unwrap().is_empty(), "{members}");
    // Removing someone who is not on the roster is a miss, not a silent success.
    let (status, _) = app
        .json(
            "DELETE",
            &format!("{members_path}/{viewer_id}"),
            None,
            Some(&owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, events) = app
        .json("GET", "/api/v1/audit-events", None, Some(&owner_token))
        .await;
    for action in ["grant", "revoke"] {
        assert!(
            events.as_array().unwrap().iter().any(|event| {
                event["action"] == action && event["resource_type"] == "team_member"
            }),
            "no {action} audit event: {events}"
        );
    }
}

#[tokio::test]
async fn team_membership_rejects_another_organizations_user() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, team) = app
        .json(
            "POST",
            "/api/v1/teams",
            Some(json!({"name": "Security"})),
            Some(&token),
        )
        .await;
    let team_id = team["id"].as_str().unwrap().to_string();

    // A second organization with its own owner. The `users` foreign key alone would accept this id,
    // and the roster is readable back, so the service has to reject it.
    let mut other = TestApp::spawn().await;
    other.setup().await;
    let other_token = other.token.clone();
    let (_, foreign_users) = other
        .json("GET", "/api/v1/users", None, Some(&other_token))
        .await;
    let foreign_id = foreign_users.as_array().unwrap()[0]["id"].as_str().unwrap();

    let (status, body) = app
        .json(
            "POST",
            &format!("/api/v1/teams/{team_id}/members"),
            Some(json!({"user_id": foreign_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn treatment_coverage_derives_mitigating_controls_and_flags_unsupported_mitigation() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Treatment coverage").await;
    let coverage_path = format!("/api/v1/threat-models/{model_id}/treatment-coverage");

    // A hand-written threat so the chain starts from a known record, then a risk on it.
    let (status, threat) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"title": "Replay of a captured webhook", "severity": "high"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{threat}");
    let threat_id = threat["id"].as_str().unwrap().to_string();
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Replay risk", "threat_id": threat_id, "breakdown": dread(8)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap().to_string();

    // No treatment and no control yet.
    let (status, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["risks"], 1, "{body}");
    assert_eq!(body["summary"]["untreated"], 1, "{body}");
    assert_eq!(body["summary"]["unsupported_mitigation"], 0, "{body}");
    let row = &body["risks"][0];
    assert_eq!(row["risk_id"], risk_id.as_str());
    assert_eq!(row["mitigating_controls"], 0, "{body}");
    assert!(row["strategy"].is_null(), "{body}");

    // Claiming mitigation with nothing behind it is exactly the gap this projection exists to show.
    let (status, treated) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({"strategy": "mitigate", "notes": "rotate the shared secret"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treated}");
    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(body["summary"]["untreated"], 0, "{body}");
    assert_eq!(body["summary"]["unsupported_mitigation"], 1, "{body}");
    assert_eq!(body["risks"][0]["strategy"], "mitigate", "{body}");
    assert_eq!(body["risks"][0]["unsupported_mitigation"], true, "{body}");

    // An accepted risk does not depend on a control, so it is not flagged.
    let (status, second) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Accepted risk", "threat_id": threat_id, "breakdown": dread(4)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second_id = second["id"].as_str().unwrap().to_string();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{second_id}/treat"),
            Some(json!({"strategy": "accept", "notes": "tolerated for now"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(body["summary"]["unsupported_mitigation"], 1, "{body}");

    // Attach a control to the threat: the mitigation now has something behind it.
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "rotate-shared-secret", "threat_id": threat_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap().to_string();
    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(body["summary"]["unsupported_mitigation"], 0, "{body}");
    assert_eq!(body["summary"]["with_verified_control"], 0, "{body}");
    let first = body["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["risk_id"] == risk_id.as_str())
        .unwrap();
    assert_eq!(first["mitigating_controls"], 1, "{body}");
    assert_eq!(first["verified_controls"], 0, "{body}");

    // A failed verification is a control, but not a verified one.
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "fail", "notes": "still using the old secret"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(body["summary"]["with_verified_control"], 0, "{body}");

    // Passing requires evidence for a catalog control, so link one and then pass.
    let (status, evidence) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/evidence"),
            Some(json!({
                "kind": "note",
                "title": "Rotation runbook",
                "body": "{\"text\":\"secret rotated per tenant\"}",
                "related_type": "control",
                "related_id": control_id
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let (status, verified) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/verify"),
            Some(json!({"result": "pass", "notes": "rotation confirmed"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified", "{verified}");
    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    // Both risks come from the same threat, so both derive the same control: a control mitigates
    // the threat, and therefore every risk that threat produced.
    assert_eq!(body["summary"]["with_verified_control"], 2, "{body}");
    let first = body["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["risk_id"] == risk_id.as_str())
        .unwrap();
    assert_eq!(first["verified_controls"], 1, "{body}");

    // Another organization cannot read this model's coverage.
    let mut other = TestApp::spawn().await;
    other.setup().await;
    let other_token = other.token.clone();
    let (status, _) = other
        .json("GET", &coverage_path, None, Some(&other_token))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn treatment_coverage_counts_controls_linked_through_the_join_table() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Secondary link").await;
    let coverage_path = format!("/api/v1/threat-models/{model_id}/treatment-coverage");

    let (_, first) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"title": "First threat"})),
            Some(&token),
        )
        .await;
    let (_, second) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/threats"),
            Some(json!({"title": "Second threat"})),
            Some(&token),
        )
        .await;
    let first_id = first["id"].as_str().unwrap().to_string();
    let second_id = second["id"].as_str().unwrap().to_string();

    // The control's primary link is the first threat; the second threat is an extra link.
    let (status, control) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/controls"),
            Some(json!({"control_id": "rotate-shared-secret", "threat_id": first_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["id"].as_str().unwrap().to_string();
    let (status, linked) = app
        .json(
            "POST",
            &format!("/api/v1/controls/{control_id}/threats"),
            Some(json!({"threat_id": second_id})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{linked}");

    for threat_id in [&first_id, &second_id] {
        let (_, risk) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/risks"),
                Some(json!({"title": "Risk", "threat_id": threat_id, "breakdown": dread(2)})),
                Some(&token),
            )
            .await;
        let (status, _) = app
            .json(
                "POST",
                &format!("/api/v1/risks/{}/treat", risk["id"].as_str().unwrap()),
                Some(json!({"strategy": "mitigate", "notes": "covered"})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (_, body) = app.json("GET", &coverage_path, None, Some(&token)).await;
    assert_eq!(body["summary"]["risks"], 2, "{body}");
    assert_eq!(
        body["summary"]["unsupported_mitigation"], 0,
        "the extra threat link counts as a mitigating control too: {body}"
    );
    for row in body["risks"].as_array().unwrap() {
        assert_eq!(row["mitigating_controls"], 1, "{body}");
    }
}

async fn suppression_fixture(app: &TestApp, token: &str) -> (String, Vec<Value>) {
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Suppression expiry"})),
            Some(token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap().to_string();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Suppression model", "environment": "production", "profile": "web-api"})),
            Some(token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap().to_string();
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(token, &model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(token),
        )
        .await;
    let pending = candidates
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .cloned()
        .collect();
    (model_id, pending)
}

async fn candidate_row(app: &TestApp, token: &str, model_id: &str, id: &str) -> Value {
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(token),
        )
        .await;
    candidates
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .cloned()
        .expect("candidate row")
}

async fn candidate_in_inbox(app: &TestApp, token: &str, id: &str) -> Option<Value> {
    let (_, inbox) = app
        .json("GET", "/api/v1/candidates", None, Some(token))
        .await;
    inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .cloned()
}

#[tokio::test]
async fn expired_suppression_returns_to_candidate_review() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    assert!(pending.len() >= 3, "{}", pending.len());
    let total = pending.len() as i64;
    let expired_id = pending[0]["id"].as_str().unwrap().to_string();
    let current_id = pending[1]["id"].as_str().unwrap().to_string();
    let forever_id = pending[2]["id"].as_str().unwrap().to_string();
    let expired_title = pending[0]["title"].as_str().unwrap().to_string();

    for (id, expiry) in [
        (&expired_id, Some("2020-01-01T00:00:00Z")),
        (&current_id, Some("2099-01-01")),
        (&forever_id, None),
    ] {
        let mut body = json!({"reason": "temporary exception"});
        if let Some(expiry) = expiry {
            body["expires_at"] = json!(expiry);
        }
        let (status, suppressed) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{id}/suppress"),
                Some(body),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{suppressed}");
    }

    // A suppression still inside its window, and one without an expiry, stay reviewed.
    assert_eq!(
        candidate_row(&app, &token, &model_id, &current_id).await["status"],
        "suppressed"
    );
    assert_eq!(
        candidate_row(&app, &token, &model_id, &forever_id).await["status"],
        "suppressed"
    );
    assert!(candidate_in_inbox(&app, &token, &current_id)
        .await
        .is_none());
    assert!(candidate_in_inbox(&app, &token, &forever_id)
        .await
        .is_none());

    // The suppression whose expiry has passed is pending review again everywhere.
    let row = candidate_row(&app, &token, &model_id, &expired_id).await;
    assert_eq!(row["status"], "candidate", "{row}");
    assert_eq!(
        row["suppression_expires_at"], "2020-01-01T00:00:00.000Z",
        "{row}"
    );
    let inbox_row = candidate_in_inbox(&app, &token, &expired_id)
        .await
        .expect("expired suppression must return to the Candidates queue");
    assert_eq!(inbox_row["status"], "candidate", "{inbox_row}");
    let (_, dash) = app
        .json("GET", "/api/v1/dashboard", None, Some(&token))
        .await;
    assert_eq!(
        dash["open_candidates"],
        total - 2,
        "dashboard open_candidates must count the expired suppression: {dash}"
    );

    let (_, found) = app
        .json(
            "GET",
            &format!("/api/v1/search?q={}", expired_title.replace(' ', "%20")),
            None,
            Some(&token),
        )
        .await;
    assert!(
        found["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["kind"] == "candidate" && hit["id"] == expired_id.as_str()),
        "search must find the expired suppression as a pending candidate: {found}"
    );

    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "technical", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    let section = body.split("## Candidates").nth(1).unwrap_or("");
    let section = section.split("\n## ").next().unwrap_or("");
    assert!(
        section.contains(&expired_title),
        "technical report must list the expired suppression as awaiting review: {body}"
    );

    // A copy made from the export keeps the expired suppression pending review too.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains("suppression_expires_at"),
        "export must carry the suppression expiry: {yaml}"
    );
    let copy_id = seed_project_model(&app, &token, "Suppression copy").await;
    let (status, committed) = app.import_and_commit(&token, &copy_id, &yaml).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, copied) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{copy_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let copied_rows = copied.as_array().unwrap();
    let copied_expired = copied_rows
        .iter()
        .find(|c| c["title"] == expired_title.as_str())
        .expect("copied candidate");
    assert_eq!(
        copied_expired["status"], "candidate",
        "copied expired suppression must be pending review: {copied}"
    );
    let copied_current = copied_rows
        .iter()
        .find(|c| c["id"] == current_id.as_str() || c["suppression_expires_at"] == "2099-01-01")
        .expect("copied current suppression");
    assert_eq!(
        copied_current["status"], "suppressed",
        "copied unexpired suppression must stay suppressed: {copied}"
    );

    // It can be reviewed again: accepting it materializes the threat chain.
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{expired_id}/accept"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["status"], "accepted", "{accepted}");
}

#[tokio::test]
async fn analyze_refreshes_evidence_on_an_expired_suppression() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired suppress evidence").await;
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(stamp_architecture()),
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
    let (_, candidates) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    let pending = candidates
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "candidate")
        .cloned()
        .collect::<Vec<_>>();
    assert!(!pending.is_empty(), "{candidates}");
    let id = pending[0]["id"].as_str().unwrap().to_string();
    let before = pending[0]["evidence_json"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let before_explain = pending[0]["explanation_json"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let (status, suppressed) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{id}/suppress"),
            Some(json!({"reason": "temporary", "expires_at": "2020-01-01T00:00:00Z"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{suppressed}");

    let mut renamed = stamp_architecture();
    renamed["elements"][1]["name"] = json!("Renamed API Gateway");
    let (status, _) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/architecture"),
            Some(renamed),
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

    let row = candidate_row(&app, &token, &model_id, &id).await;
    assert_eq!(row["status"], "candidate", "{row}");
    let after = row["evidence_json"].as_str().unwrap_or("");
    let after_explain = row["explanation_json"].as_str().unwrap_or("");
    assert!(
        after != before || after_explain != before_explain,
        "re-analyze must refresh evidence or explanation on an expired suppression
before evidence={before}
after evidence={after}
before explain={before_explain}
after explain={after_explain}"
    );
}

#[tokio::test]
async fn suppression_expiry_is_validated_and_bulk_expiry_is_honored() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    let first = pending[0]["id"].as_str().unwrap().to_string();
    let second = pending[1]["id"].as_str().unwrap().to_string();

    let (status, bad) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{first}/suppress"),
            Some(json!({"reason": "bad date", "expires_at": "next quarter"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let (status, bulk) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({
                "action": "suppress",
                "ids": [first, second],
                "reason": "bulk temporary exception",
                "expires_at": "2020-06-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bulk}");
    for id in [&first, &second] {
        let row = candidate_row(&app, &token, &model_id, id).await;
        assert_eq!(row["status"], "candidate", "{row}");
        assert!(
            candidate_in_inbox(&app, &token, id).await.is_some(),
            "bulk suppression past its date must be back in the Candidates queue"
        );
    }

    // Re-suppressing with a future expiry takes it out of review again.
    let (status, again) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{first}/suppress"),
            Some(
                json!({"reason": "still out of scope", "expires_at": "2099-01-01T00:00:00+08:00"}),
            ),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["status"], "suppressed", "{again}");
    assert!(candidate_in_inbox(&app, &token, &first).await.is_none());
}

async fn gate_blocker_codes(
    app: &TestApp,
    token: &str,
    model_id: &str,
) -> (bool, Vec<String>, String) {
    let (status, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    let codes = gate["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            format!(
                "{}:{}",
                b["code"].as_str().unwrap(),
                b["subject_id"].as_str().unwrap()
            )
        })
        .collect();
    (
        gate["allowed"].as_bool().unwrap(),
        codes,
        gate["posture"].as_str().unwrap_or("").to_string(),
    )
}

async fn review_candidate_as(app: &TestApp, token: &str, id: &str, action: &str, body: Value) {
    let (status, response) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{id}/{action}"),
            Some(body),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
}

async fn executive_markdown(app: &TestApp, token: &str, model_id: &str) -> String {
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    report["body"].as_str().unwrap_or("").to_string()
}

/// A model whose Analyze run left high candidates waiting for review is not releasable: the
/// Review tab, the Candidates queue, and dashboard open_candidates all count that work, so the
/// release gate, the publish transition, and the executive posture must not call it acceptable.
#[tokio::test]
async fn pending_candidates_block_release_until_reviewed() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    let high: Vec<String> = pending
        .iter()
        .filter(|c| c["severity"] == "high" || c["severity"] == "critical")
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert!(high.len() >= 2, "{pending:?}");

    let (allowed, codes, posture) = gate_blocker_codes(&app, &token, &model_id).await;
    assert!(!allowed, "pending high candidates must block release");
    for id in &high {
        assert!(
            codes.contains(&format!("pending_candidate:{id}")),
            "gate must name pending candidate {id}: {codes:?}"
        );
    }
    assert!(
        codes.iter().all(|c| c.starts_with("pending_candidate:")),
        "only pending candidates block here: {codes:?}"
    );
    assert_eq!(
        codes.len(),
        high.len(),
        "candidates below the high bar do not block the default policy: {codes:?}"
    );
    assert_eq!(posture, "Elevated — threat candidates await review");

    let body = executive_markdown(&app, &token, &model_id).await;
    assert!(
        body.contains("Elevated — threat candidates await review"),
        "executive report must agree with the gate: {body}"
    );
    assert!(
        !body.contains("Acceptable pending remaining treatments"),
        "{body}"
    );

    // A copy made from the export carries the same unreviewed candidates.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    let copy_id = seed_project_model(&app, &token, "Pending candidate copy").await;
    let (status, committed) = app.import_and_commit(&token, &copy_id, &yaml).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (allowed, codes, _) = gate_blocker_codes(&app, &token, &copy_id).await;
    assert!(
        !allowed
            && codes
                .iter()
                .filter(|c| c.starts_with("pending_candidate:"))
                .count()
                == high.len(),
        "copied model must keep pending candidates blocking release: {codes:?}"
    );

    for next in ["in_review", "approved"] {
        let (status, model) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/transition"),
                Some(json!({"status": next})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{model}");
    }
    let (status, blocked) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blocked}");
    assert!(
        blocked["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("pending_candidate"),
        "{blocked}"
    );

    // Reviewing every candidate settles the review queue, whatever the decision.
    for (index, candidate) in pending.iter().enumerate() {
        let id = candidate["id"].as_str().unwrap();
        match index % 3 {
            0 => {
                review_candidate_as(
                    &app,
                    &token,
                    id,
                    "reject",
                    json!({"reason": "not applicable"}),
                )
                .await
            }
            1 => {
                review_candidate_as(
                    &app,
                    &token,
                    id,
                    "suppress",
                    json!({"reason": "handled elsewhere"}),
                )
                .await
            }
            _ => {
                review_candidate_as(
                    &app,
                    &token,
                    id,
                    "suppress",
                    json!({"reason": "later", "expires_at": "2099-01-01"}),
                )
                .await
            }
        }
    }
    let (allowed, codes, posture) = gate_blocker_codes(&app, &token, &model_id).await;
    assert!(
        allowed,
        "reviewed candidates must leave the gate: {codes:?}"
    );
    assert_eq!(posture, "Acceptable pending remaining treatments");
    let (status, published) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/transition"),
            Some(json!({"status": "published"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{published}");
}

/// A suppression that has expired puts its high candidate back in review, so it blocks release
/// again until someone decides; a suppression still in force does not.
#[tokio::test]
async fn expired_suppression_blocks_release_again() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    let high: Vec<String> = pending
        .iter()
        .filter(|c| c["severity"] == "high")
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert!(high.len() >= 2);
    for candidate in &pending {
        let id = candidate["id"].as_str().unwrap();
        let body = if id == high[0] {
            json!({"reason": "temporary", "expires_at": "2020-01-01"})
        } else if id == high[1] {
            json!({"reason": "temporary", "expires_at": "2099-01-01T00:00:00Z"})
        } else {
            json!({"reason": "handled elsewhere"})
        };
        review_candidate_as(&app, &token, id, "suppress", body).await;
    }
    let (allowed, codes, posture) = gate_blocker_codes(&app, &token, &model_id).await;
    assert!(!allowed, "an expired suppression is pending review again");
    assert_eq!(
        codes,
        vec![format!("pending_candidate:{}", high[0])],
        "only the expired suppression blocks: {codes:?}"
    );
    assert_eq!(posture, "Elevated — threat candidates await review");
    let body = executive_markdown(&app, &token, &model_id).await;
    assert!(
        body.contains("Elevated — threat candidates await review"),
        "{body}"
    );

    // Deciding again without an expiry settles it.
    review_candidate_as(
        &app,
        &token,
        &high[0],
        "suppress",
        json!({"reason": "still handled elsewhere"}),
    )
    .await;
    let (allowed, codes, posture) = gate_blocker_codes(&app, &token, &model_id).await;
    assert!(allowed, "{codes:?}");
    assert_eq!(posture, "Acceptable pending remaining treatments");
}

#[tokio::test]
async fn search_labels_expired_rule_exceptions() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Search exception expiry").await;
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let cases = [
        (
            "stride.spoofing-unauthenticated-entry",
            "expiryprobe never",
            None,
        ),
        (
            "stride.tampering-unvalidated-input",
            "expiryprobe today",
            Some(today.clone()),
        ),
        (
            "stride.repudiation-missing-audit",
            "expiryprobe past date",
            Some("2020-01-01".to_string()),
        ),
        (
            "stride.information-disclosure",
            "expiryprobe past time",
            Some("2020-01-01T00:00:00Z".to_string()),
        ),
        (
            "stride.denial-of-service",
            "expiryprobe future time",
            Some("2999-01-01T00:00:00Z".to_string()),
        ),
    ];
    let mut ids = Vec::new();
    for (rule_id, reason, expires) in &cases {
        let mut body = json!({"rule_id": rule_id, "reason": reason});
        if let Some(expires) = expires {
            body["expires_at"] = json!(expires);
        }
        let (status, created) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/rule-exceptions"),
                Some(body),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        ids.push(created["id"].as_str().unwrap().to_string());
    }
    let (status, found) = app
        .json("GET", "/api/v1/search?q=expiryprobe", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let hits = found["hits"].as_array().unwrap();
    let subtitle = |id: &str| -> String {
        hits.iter()
            .find(|hit| hit["kind"] == "exception" && hit["id"] == id)
            .unwrap_or_else(|| panic!("missing exception {id}: {found}"))["subtitle"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(subtitle(&ids[0]), "expiryprobe never");
    assert_eq!(
        subtitle(&ids[1]),
        format!("expiryprobe today — expires {today}"),
        "a date-only expiry stays active through that UTC day"
    );
    assert_eq!(
        subtitle(&ids[2]),
        "expiryprobe past date — expired 2020-01-01 (no longer skips the rule)"
    );
    let past_time = subtitle(&ids[3]);
    assert!(
        past_time.starts_with("expiryprobe past time — expired ")
            && past_time.ends_with("(no longer skips the rule)"),
        "{past_time}"
    );
    let future_time = subtitle(&ids[4]);
    assert!(
        future_time.starts_with("expiryprobe future time — expires "),
        "{future_time}"
    );
    let hit = hits
        .iter()
        .find(|hit| hit["kind"] == "exception" && hit["id"] == ids[2])
        .unwrap();
    assert!(
        hit["href"]
            .as_str()
            .unwrap()
            .contains(&format!("tab=candidates&selected={}", ids[2])),
        "{hit}"
    );
}

#[tokio::test]
async fn import_normalizes_rule_exception_expiry() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import exception expiry").await;
    let doc = |expires: &str| {
        format!(
            "schema_version: \"1.0\"\nid: tm-import-exception\nname: Import exception\nelements:\n  - id: api\n    type: process\n    name: API\nflows: []\nsecurity:\n  threats: []\n  scenarios: []\n  risks: []\n  controls: []\n  rule_exceptions:\n    - id: exc-import-1\n      rule_id: stride.spoofing-unauthenticated-entry\n      reason: imported partner gateway\n      expires_at: \"{expires}\"\n"
        )
    };
    let list_exceptions = |_: ()| format!("/api/v1/threat-models/{model_id}/rule-exceptions");

    // An expiry the API would reject is refused before anything is written.
    let (status, rejected) = app
        .import_and_commit(&token, &model_id, &doc("next tuesday"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert!(rejected.to_string().contains("expires_at"), "{rejected}");
    let (status, listed) = app
        .json("GET", &list_exceptions(()), None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 0, "{listed}");

    // An RFC3339 expiry with an offset is stored in UTC, as the API stores it.
    let (status, committed) = app
        .import_and_commit(&token, &model_id, &doc("2030-01-01T08:00:00+08:00"))
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app
        .json("GET", &list_exceptions(()), None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(
        listed[0]["expires_at"], "2030-01-01T00:00:00.000Z",
        "{listed}"
    );

    // A date-only expiry is kept as written.
    let (status, committed) = app
        .import_and_commit(&token, &model_id, &doc("2030-06-30"))
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app
        .json("GET", &list_exceptions(()), None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed[0]["expires_at"], "2030-06-30", "{listed}");
}

#[tokio::test]
async fn import_normalizes_candidate_suppression_expiry() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import suppression expiry").await;
    let doc = |expires: &str| {
        format!(
            "schema_version: \"1.0\"\nid: tm-import-suppression\nname: Import suppression\nelements:\n  - id: api\n    type: process\n    name: API\nflows: []\nsecurity:\n  threats: []\n  scenarios: []\n  risks: []\n  controls: []\n  candidates:\n    - id: cand-import-1\n      rule_id: stride.spoofing-unauthenticated-entry\n      rule_version: \"1\"\n      fingerprint: fp-import-suppression\n      title: Imported suppressed candidate\n      status: suppressed\n      suppression_reason: partner gateway\n      suppression_expires_at: \"{expires}\"\n"
        )
    };
    let stored = |_: ()| format!("/api/v1/threat-models/{model_id}/candidates");

    // An expiry the suppress API would reject is refused before anything is written.
    let (status, rejected) = app
        .import_and_commit(&token, &model_id, &doc("next tuesday"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert!(
        rejected.to_string().contains("suppression_expires_at"),
        "{rejected}"
    );
    let (status, listed) = app.json("GET", &stored(()), None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 0, "{listed}");

    // An RFC3339 expiry with an offset is stored in UTC, as the suppress API stores it.
    let (status, committed) = app
        .import_and_commit(&token, &model_id, &doc("2030-01-01T08:00:00+08:00"))
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app.json("GET", &stored(()), None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(
        listed[0]["suppression_expires_at"], "2030-01-01T00:00:00.000Z",
        "{listed}"
    );
    assert_eq!(listed[0]["status"], "suppressed", "{listed}");

    // A date-only expiry is kept as written.
    let (status, committed) = app
        .import_and_commit(&token, &model_id, &doc("2030-06-30"))
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app.json("GET", &stored(()), None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        listed[0]["suppression_expires_at"], "2030-06-30",
        "{listed}"
    );

    // An expired suppression imported with an offset that is still ahead as written is
    // pending review again, the same as one suppressed through the API.
    let (status, committed) = app
        .import_and_commit(&token, &model_id, &doc("2020-01-01T08:00:00+08:00"))
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app.json("GET", &stored(()), None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        listed[0]["suppression_expires_at"], "2020-01-01T00:00:00.000Z",
        "{listed}"
    );
    assert_eq!(listed[0]["status"], "candidate", "{listed}");
}

#[tokio::test]
async fn accepting_a_risk_rejects_an_unrecognized_review_date() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Acceptance expiry validation").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Acceptance expiry probe", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap().to_string();
    let treatments_path = format!("/api/v1/risks/{risk_id}/treatments");

    // An unrecognized review date never compares as past, so it is refused on both accept paths.
    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Accepted with an unreadable review date",
                "accept_expires_at": "next year"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert!(
        rejected.to_string().contains("accept_expires_at"),
        "{rejected}"
    );
    let (status, rejected) = app
        .json(
            "PATCH",
            &format!("/api/v1/risks/{risk_id}/status"),
            Some(json!({
                "status": "accepted",
                "notes": "Accepted with an impossible review date",
                "accept_expires_at": "2026-02-30"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    let (_, treatments) = app.json("GET", &treatments_path, None, Some(&token)).await;
    assert_eq!(treatments.as_array().unwrap().len(), 0, "{treatments}");
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_ne!(
        risks.as_array().unwrap()[0]["status"],
        "accepted",
        "{risks}"
    );

    // A date and an RFC3339 timestamp are kept as written, so the text comparison with today
    // that decides expiry is unchanged, including for a timestamp with an offset.
    for (path_is_patch, expires) in [(false, "2099-12-31"), (true, "2099-01-01T08:00:00+08:00")] {
        let (status, accepted) = if path_is_patch {
            app.json(
                "PATCH",
                &format!("/api/v1/risks/{risk_id}/status"),
                Some(json!({
                    "status": "accepted",
                    "notes": "Accepted through the status path",
                    "accept_expires_at": expires
                })),
                Some(&token),
            )
            .await
        } else {
            app.json(
                "POST",
                &format!("/api/v1/risks/{risk_id}/treat"),
                Some(json!({
                    "strategy": "accept",
                    "notes": "Accepted through treat",
                    "accept_expires_at": expires
                })),
                Some(&token),
            )
            .await
        };
        assert_eq!(status, StatusCode::OK, "{accepted}");
        let (_, treatments) = app.json("GET", &treatments_path, None, Some(&token)).await;
        assert_eq!(
            treatments.as_array().unwrap().last().unwrap()["accept_expires_at"],
            expires,
            "{treatments}"
        );
    }
}

#[tokio::test]
async fn import_rejects_an_unrecognized_acceptance_review_date() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import acceptance expiry").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({"title": "Imported acceptance probe", "breakdown": dread(40)})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["id"].as_str().unwrap().to_string();
    let (status, _) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{risk_id}/treat"),
            Some(json!({
                "strategy": "accept",
                "notes": "Review window has passed",
                "accept_expires_at": "2020-01-01"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("2020-01-01"), "{yaml}");

    let copy_id = seed_project_model(&app, &token, "Import acceptance expiry copy").await;
    let bad = yaml.replace("2020-01-01", "whenever");
    let (status, rejected) = app.import_and_commit(&token, &copy_id, &bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}");
    assert!(
        rejected.to_string().contains("accept_expires_at"),
        "{rejected}"
    );
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{copy_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(risks.as_array().unwrap().len(), 0, "{risks}");

    // An RFC3339 review date with an offset is kept as written, as the accept API keeps it.
    let offset = yaml.replace("2020-01-01", "2020-01-02T01:00:00+08:00");
    let (status, committed) = app.import_and_commit(&token, &copy_id, &offset).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, risks) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{copy_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    let copied = risks.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, treatments) = app
        .json(
            "GET",
            &format!("/api/v1/risks/{copied}/treatments"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(
        treatments.as_array().unwrap().last().unwrap()["accept_expires_at"],
        "2020-01-02T01:00:00+08:00",
        "{treatments}"
    );
}

#[tokio::test]
async fn search_and_risks_queue_mark_an_expired_acceptance() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Expired acceptance visibility").await;
    let mut ids = Vec::new();
    for (title, expires) in [
        ("acceptprobe expired", Some("2020-01-01")),
        ("acceptprobe current", Some("2099-01-01")),
        ("acceptprobe undated", None),
    ] {
        let (status, risk) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/risks"),
                Some(json!({"title": title, "breakdown": dread(40)})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{risk}");
        let risk_id = risk["id"].as_str().unwrap().to_string();
        let mut body = json!({"strategy": "accept", "notes": "Accepted for the visibility probe"});
        if let Some(expires) = expires {
            body["accept_expires_at"] = json!(expires);
        }
        let (status, accepted) = app
            .json(
                "POST",
                &format!("/api/v1/risks/{risk_id}/treat"),
                Some(body),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{accepted}");
        ids.push(risk_id);
    }

    let (status, found) = app
        .json("GET", "/api/v1/search?q=acceptprobe", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    let hits = found["hits"].as_array().unwrap();
    let subtitle = |id: &str| -> String {
        hits.iter()
            .find(|hit| hit["kind"] == "risk" && hit["id"] == id)
            .unwrap_or_else(|| panic!("missing risk {id}: {found}"))["subtitle"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(subtitle(&ids[0]), "accepted (expired 2020-01-01)");
    assert_eq!(subtitle(&ids[1]), "accepted");
    assert_eq!(subtitle(&ids[2]), "accepted");

    let (_, inbox) = app.json("GET", "/api/v1/risks", None, Some(&token)).await;
    let rows = inbox.as_array().unwrap();
    let expired = rows
        .iter()
        .find(|row| row["id"] == ids[0].as_str())
        .unwrap_or_else(|| panic!("expired acceptance missing from the Risks queue: {inbox}"));
    assert_eq!(expired["status"], "accepted", "{expired}");
    assert_eq!(expired["accept_expires_at"], "2020-01-01", "{expired}");
    assert!(
        rows.iter()
            .all(|row| row["id"] != ids[1].as_str() && row["id"] != ids[2].as_str()),
        "current acceptances must stay out of the Risks queue: {inbox}"
    );
}

#[tokio::test]
async fn model_risk_reads_carry_the_latest_acceptance_review_date() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Model risks review date").await;
    let mut ids = Vec::new();
    for (title, expires) in [
        ("modelprobe expired", Some("2020-01-01")),
        ("modelprobe current", Some("2099-01-01")),
        ("modelprobe undated", None),
    ] {
        let (status, risk) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/risks"),
                Some(json!({"title": title, "breakdown": dread(40)})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{risk}");
        let risk_id = risk["id"].as_str().unwrap().to_string();
        let mut body = json!({"strategy": "accept", "notes": "Accepted for the model risks probe"});
        if let Some(expires) = expires {
            body["accept_expires_at"] = json!(expires);
        }
        let (status, accepted) = app
            .json(
                "POST",
                &format!("/api/v1/risks/{risk_id}/treat"),
                Some(body),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{accepted}");
        ids.push(risk_id);
    }
    // Accepting the expired risk again without a review date clears the earlier expiry, so the
    // list must read the latest treatment rather than any earlier dated one.
    let (status, renewed) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{}/treat", ids[0]),
            Some(json!({"strategy": "accept", "notes": "Renewed without a review date"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    let (status, treated) = app
        .json(
            "POST",
            &format!("/api/v1/risks/{}/treat", ids[1]),
            Some(
                json!({"strategy": "accept", "notes": "Renewed", "accept_expires_at": "2020-02-02"}),
            ),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{treated}");

    let (status, list) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 3, "{list}");
    let date = |id: &str| -> serde_json::Value {
        rows.iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("missing risk {id}: {list}"))["accept_expires_at"]
            .clone()
    };
    assert_eq!(date(&ids[0]), serde_json::Value::Null, "{list}");
    assert_eq!(date(&ids[1]), "2020-02-02", "{list}");
    assert_eq!(date(&ids[2]), serde_json::Value::Null, "{list}");

    // The treat response is the risk as the model reads it, so it carries the same review date.
    assert_eq!(treated["accept_expires_at"], "2020-02-02", "{treated}");
    assert_eq!(
        renewed["accept_expires_at"],
        serde_json::Value::Null,
        "{renewed}"
    );
}

#[tokio::test]
async fn accepting_or_rejecting_a_reopened_candidate_clears_the_old_suppression_expiry() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    assert!(pending.len() >= 3, "{}", pending.len());
    let (bulk_model_id, bulk_pending) = suppression_fixture(&app, &token).await;
    assert!(!bulk_pending.is_empty(), "{bulk_pending:?}");
    let ids: Vec<String> = pending[..3]
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    let bulk_reject_id = bulk_pending[0]["id"].as_str().unwrap().to_string();

    // Suppress every row with an expiry that has already passed, so each is pending again
    // and keeps the earlier suppression reason and expiry on the row.
    for (model, id) in [
        (&model_id, &ids[0]),
        (&model_id, &ids[1]),
        (&model_id, &ids[2]),
        (&bulk_model_id, &bulk_reject_id),
    ] {
        let (status, suppressed) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{id}/suppress"),
                Some(json!({"reason": "temporary exception", "expires_at": "2020-01-01"})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{suppressed}");
        let row = candidate_row(&app, &token, model, id).await;
        assert_eq!(row["status"], "candidate", "{row}");
        assert_eq!(row["suppression_expires_at"], "2020-01-01", "{row}");
    }

    // Single accept: the later decision replaces the suppression, so its expiry goes.
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/accept", ids[0]),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    assert!(accepted["suppression_expires_at"].is_null(), "{accepted}");
    let row = candidate_row(&app, &token, &model_id, &ids[0]).await;
    assert_eq!(row["status"], "accepted", "{row}");
    assert!(row["suppression_expires_at"].is_null(), "{row}");

    // Single reject: the rejection reason replaces the suppression reason, and the old
    // expiry goes with it.
    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/reject", ids[1]),
            Some(json!({"reason": "not applicable after review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["status"], "rejected", "{rejected}");
    assert_eq!(
        rejected["suppression_reason"], "not applicable after review",
        "{rejected}"
    );
    assert!(rejected["suppression_expires_at"].is_null(), "{rejected}");

    // Bulk accept and bulk reject behave the same way.
    let (status, bulk) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "accept", "ids": [ids[2]]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bulk}");
    let row = candidate_row(&app, &token, &model_id, &ids[2]).await;
    assert_eq!(row["status"], "accepted", "{row}");
    assert!(row["suppression_expires_at"].is_null(), "{row}");
    let (status, bulk) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "reject", "ids": [bulk_reject_id], "reason": "bulk reject"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bulk}");
    let row = candidate_row(&app, &token, &bulk_model_id, &bulk_reject_id).await;
    assert_eq!(row["status"], "rejected", "{row}");
    assert_eq!(row["suppression_reason"], "bulk reject", "{row}");
    assert!(row["suppression_expires_at"].is_null(), "{row}");

    // Suppressing a reopened candidate again records the new suppression's own expiry, and an
    // active suppression still cannot be reviewed and keeps that expiry.
    assert!(bulk_pending.len() >= 2, "{}", bulk_pending.len());
    let resuppress_id = bulk_pending[1]["id"].as_str().unwrap().to_string();
    let (status, suppressed) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{resuppress_id}/suppress"),
            Some(json!({"reason": "temporary exception", "expires_at": "2020-01-01"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{suppressed}");
    let (status, again) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{resuppress_id}/suppress"),
            Some(json!({"reason": "still excepted", "expires_at": "2099-01-01"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let row = candidate_row(&app, &token, &bulk_model_id, &resuppress_id).await;
    assert_eq!(row["status"], "suppressed", "{row}");
    assert_eq!(row["suppression_expires_at"], "2099-01-01", "{row}");
    for action in ["accept", "reject"] {
        let (status, conflict) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{resuppress_id}/{action}"),
                Some(json!({"reason": "too early"})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    }
    let row = candidate_row(&app, &token, &bulk_model_id, &resuppress_id).await;
    assert_eq!(row["status"], "suppressed", "{row}");
    assert_eq!(row["suppression_expires_at"], "2099-01-01", "{row}");
}

#[tokio::test]
async fn accepting_a_reopened_candidate_clears_the_old_suppression_reason() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (model_id, pending) = suppression_fixture(&app, &token).await;
    assert!(pending.len() >= 4, "{}", pending.len());
    let ids: Vec<String> = pending[..4]
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();

    // Suppress with an expiry that has already passed, so each row is pending again and
    // keeps the earlier suppression reason.
    for id in &ids {
        let (status, suppressed) = app
            .json(
                "POST",
                &format!("/api/v1/candidates/{id}/suppress"),
                Some(json!({"reason": "temporary exception", "expires_at": "2020-01-01"})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{suppressed}");
        let row = candidate_row(&app, &token, &model_id, id).await;
        assert_eq!(row["status"], "candidate", "{row}");
        assert_eq!(row["suppression_reason"], "temporary exception", "{row}");
    }

    // Single accept: the earlier suppression reason no longer describes the decision.
    let (status, accepted) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/accept", ids[0]),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    assert!(accepted["suppression_reason"].is_null(), "{accepted}");
    let row = candidate_row(&app, &token, &model_id, &ids[0]).await;
    assert_eq!(row["status"], "accepted", "{row}");
    assert!(row["suppression_reason"].is_null(), "{row}");

    // Bulk accept behaves the same way.
    let (status, bulk) = app
        .json(
            "POST",
            "/api/v1/candidates/bulk",
            Some(json!({"action": "accept", "ids": [ids[1]]})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bulk}");
    let row = candidate_row(&app, &token, &model_id, &ids[1]).await;
    assert_eq!(row["status"], "accepted", "{row}");
    assert!(row["suppression_reason"].is_null(), "{row}");

    // Reject still records the rejection reason in place of the suppression reason.
    let (status, rejected) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/reject", ids[2]),
            Some(json!({"reason": "not applicable after review"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(
        rejected["suppression_reason"], "not applicable after review",
        "{rejected}"
    );

    // A reopened candidate that is still pending keeps the earlier suppression reason, and
    // suppressing it again records the new suppression's own reason.
    let row = candidate_row(&app, &token, &model_id, &ids[3]).await;
    assert_eq!(row["status"], "candidate", "{row}");
    assert_eq!(row["suppression_reason"], "temporary exception", "{row}");
    let (status, again) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/suppress", ids[3]),
            Some(json!({"reason": "still excepted", "expires_at": "2099-01-01"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let row = candidate_row(&app, &token, &model_id, &ids[3]).await;
    assert_eq!(row["status"], "suppressed", "{row}");
    assert_eq!(row["suppression_reason"], "still excepted", "{row}");
    // An active suppression cannot be accepted, so its reason is never cleared.
    let (status, conflict) = app
        .json(
            "POST",
            &format!("/api/v1/candidates/{}/accept", ids[3]),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    let row = candidate_row(&app, &token, &model_id, &ids[3]).await;
    assert_eq!(row["status"], "suppressed", "{row}");
    assert_eq!(row["suppression_reason"], "still excepted", "{row}");

    // The export carries the cleared reason as absent for the accepted rows.
    let (status, exported) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    assert!(
        !exported.to_string().contains("temporary exception"),
        "{exported}"
    );
}

#[tokio::test]
async fn import_keeps_a_reason_stored_on_an_accepted_candidate() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Import accepted reason").await;
    let doc = "schema_version: \"1.0\"\nid: tm-import-accepted\nname: Import accepted\nelements:\n  - id: api\n    type: process\n    name: API\nflows: []\nsecurity:\n  threats: []\n  scenarios: []\n  risks: []\n  controls: []\n  candidates:\n    - id: cand-acc-1\n      rule_id: stride.spoofing-unauthenticated-entry\n      rule_version: \"1\"\n      fingerprint: fp-import-accepted\n      title: Imported accepted candidate\n      status: accepted\n      suppression_reason: kept from partner file\n";
    let (status, committed) = app.import_and_commit(&token, &model_id, doc).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, listed) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/candidates"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed[0]["status"], "accepted", "{listed}");
    assert_eq!(
        listed[0]["suppression_reason"], "kept from partner file",
        "{listed}"
    );
}

#[tokio::test]
async fn gate_policy_travels_through_export_import_and_snapshot_restore() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Gate policy carry").await;
    let strict = json!({"policy": {
        "fail_on_level": "medium",
        "fail_on_finding_severity": "high",
        "require_controls_verified": false,
        "fail_on_expired_acceptance": false
    }});
    let (status, stored) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(strict),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{stored}");

    // Export carries the model's own release policy.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("gate_policy:"), "{yaml}");
    assert!(yaml.contains("fail_on_level: medium"), "{yaml}");
    assert!(yaml.contains("fail_on_expired_acceptance: false"), "{yaml}");

    // The executive report rendered from that file states the same bar as the stored policy.
    let file_report = application::file_report(&yaml, "executive").unwrap();
    assert!(
        file_report.contains("Blocks risks at medium or above"),
        "{file_report}"
    );
    assert_eq!(
        application::file_gate_policy(&yaml).unwrap().fail_on_level,
        "medium"
    );

    // A snapshot taken under the strict policy, then the policy is cleared.
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "strict"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let strict_id = snap["id"].as_str().unwrap().to_string();
    let (status, defaults_snap) = app
        .json(
            "PUT",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            Some(json!({"policy": null})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{defaults_snap}");
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=json"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let exported: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        exported.get("gate_policy").is_some_and(Value::is_null),
        "{exported}"
    );
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "defaults"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let defaults_id = snap["id"].as_str().unwrap().to_string();

    // Restoring the strict snapshot brings the strict bar back.
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{strict_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (_, policy) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy["is_custom"], true, "{policy}");
    assert_eq!(policy["policy"]["fail_on_level"], "medium", "{policy}");
    assert_eq!(
        policy["policy"]["fail_on_expired_acceptance"], false,
        "{policy}"
    );

    // Restoring a snapshot taken under the defaults puts the defaults back.
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{defaults_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let (_, policy) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy["is_custom"], false, "{policy}");
    assert_eq!(policy["policy"]["fail_on_level"], "high", "{policy}");

    // Importing the strict export into another model gives the copy the same bar.
    let other = seed_project_model(&app, &token, "Gate policy copy").await;
    let (status, staged) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other}/import"),
            Some(json!({"content": yaml})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{staged}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, policy) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{other}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy["is_custom"], true, "{policy}");
    assert_eq!(policy["policy"]["fail_on_level"], "medium", "{policy}");

    // A file written before the policy travelled omits it and leaves the stored policy alone.
    let older = "schema_version: \"1.0\"\nid: older\nname: Older file\nelements: []\nflows: []\nboundaries: []\n";
    assert!(application::file_gate_policy(older).unwrap().fail_on_level == "high");
    let (status, staged) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other}/import"),
            Some(json!({"content": older})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{staged}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, policy) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{other}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy["is_custom"], true, "{policy}");
    assert_eq!(policy["policy"]["fail_on_level"], "medium", "{policy}");

    // A file naming a severity the platform does not have is refused, not stored.
    let bad = format!("{older}gate_policy:\n  fail_on_level: severe\n");
    let (status, staged) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{other}/import"),
            Some(json!({"content": bad})),
            Some(&token),
        )
        .await;
    if status == StatusCode::OK {
        let (status, committed) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{other}/import-draft/commit"),
                Some(json!({})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{committed}");
    } else {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{staged}");
    }
    let (_, policy) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{other}/gate-policy"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(policy["policy"]["fail_on_level"], "medium", "{policy}");
}

#[tokio::test]
async fn risk_model_ladder_travels_with_the_export_so_the_file_gate_agrees() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // The organization reads scores on the Likelihood x Impact ladder, where 12 is high.
    let (status, matrix) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Org matrix", "definition": {"method": "matrix"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{matrix}");

    let model_id = seed_project_model(&app, &token, "Matrix ladder carry").await;
    let (status, risk) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/risks"),
            Some(json!({
                "title": "Matrix high risk",
                "breakdown": {"method": "matrix", "likelihood": 4, "impact": 3}
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    assert_eq!(risk["final_score"], 12, "{risk}");
    assert_eq!(risk["level"], "high", "{risk}");

    let (status, gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gate}");
    assert_eq!(gate["allowed"], false, "{gate}");

    // The stored executive report labels the risk with the band the gate judged it by.
    let (status, report) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/reports"),
            Some(json!({"kind": "executive", "format": "markdown"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let body = report["body"].as_str().unwrap_or("");
    assert!(body.contains("Matrix high risk (score 12, high)"), "{body}");

    // Export carries the active risk model, so the file gate and the file report agree.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains("risk_model:"), "{yaml}");
    assert!(yaml.contains("method: matrix"), "{yaml}");

    let decision =
        application::file_gate(&yaml, &application::file_gate_policy(&yaml).unwrap()).unwrap();
    assert!(!decision.allowed, "{decision:?}");
    assert!(
        decision
            .blockers
            .iter()
            .any(|blocker| blocker.code == "open_high_risk"),
        "{decision:?}"
    );
    let file_report = application::file_report(&yaml, "executive").unwrap();
    assert!(
        file_report.contains("Elevated — high risks remain open"),
        "{file_report}"
    );
    assert!(
        file_report.contains("Matrix high risk (score 12, high)"),
        "{file_report}"
    );

    // A file written before the risk model travelled is still read on the DREAD ladder.
    let older = yaml.split("risk_model:").next().unwrap().to_string();
    let older_decision =
        application::file_gate(&older, &application::file_gate_policy(&older).unwrap()).unwrap();
    assert!(older_decision.allowed, "{older_decision:?}");

    // Importing the export into another model does not change the organization's risk model.
    let target = seed_project_model(&app, &token, "Matrix ladder copy").await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import"),
            Some(json!({"content": yaml})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (status, copied_gate) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{target}/release-gate"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{copied_gate}");
    assert_eq!(copied_gate["allowed"], false, "{copied_gate}");
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let defaults: Vec<&str> = models
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["is_default"] == true)
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert!(defaults.contains(&"Org matrix"), "{models}");
}

#[tokio::test]
async fn technical_report_names_the_risk_model_that_applies() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // The organization reads scores on a Likelihood x Impact matrix.
    let (status, matrix) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Org matrix", "definition": {"method": "matrix"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{matrix}");
    let matrix_id = matrix["id"].as_str().unwrap().to_string();

    macro_rules! technical {
        ($model_id:expr) => {{
            let (status, report) = app
                .json(
                    "POST",
                    &format!("/api/v1/threat-models/{}/reports", $model_id),
                    Some(json!({"kind": "technical", "format": "markdown"})),
                    Some(&token),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{report}");
            report["body"].as_str().unwrap_or("").to_string()
        }};
    }

    // Never analyzed: the report names the organization's current default, not DREAD.
    let fresh = seed_project_model(&app, &token, "Matrix report fresh").await;
    let body = technical!(fresh);
    assert!(body.contains("- Risk Model: Org matrix@1.0.0"), "{body}");
    assert!(!body.contains("Risk Model: DREAD@1.0.0"), "{body}");

    // Analyzed: the report names the label the analysis run recorded.
    let model_id = seed_project_model(&app, &token, "Matrix report analyzed").await;
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["risk_model_version"], "Org matrix@1.0.0", "{run}");
    let body = technical!(model_id);
    assert!(body.contains("- Risk Model: Org matrix@1.0.0"), "{body}");

    // The organization later moves to CVSS. Since 2.0.30 both the analyzed model and the
    // never-analyzed model name the current default, the model that applies to their risks.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let cvss_id = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "CVSS v3.1 base")
        .and_then(|row| row["id"].as_str())
        .unwrap()
        .to_string();
    let (status, switched) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{cvss_id}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    let body = technical!(model_id);
    assert!(
        body.contains("- Risk Model: CVSS v3.1 base@1.0.0"),
        "{body}"
    );
    let body = technical!(fresh);
    assert!(
        body.contains("- Risk Model: CVSS v3.1 base@1.0.0"),
        "{body}"
    );

    // Back to the matrix, so the export carries the matrix definition and its label.
    let (status, switched) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{matrix_id}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{switched}");

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains("risk_model_version: Org matrix@1.0.0"),
        "{yaml}"
    );
    let file_report = application::file_report(&yaml, "technical").unwrap();
    assert!(
        file_report.contains("- Risk Model: Org matrix@1.0.0"),
        "{file_report}"
    );

    // A file written by 2.0.28 carries the definition but no label: the report names the
    // definition's method instead of claiming DREAD.
    let unlabeled: String = yaml
        .lines()
        .filter(|line| !line.starts_with("risk_model_version:"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(unlabeled.contains("risk_model:"), "{unlabeled}");
    let file_report = application::file_report(&unlabeled, "technical").unwrap();
    assert!(
        file_report.contains("- Risk Model: Likelihood x Impact"),
        "{file_report}"
    );

    // A file written before 2.0.28 carries no risk model, so the report names none.
    let older = yaml.split("risk_model:").next().unwrap().to_string();
    let older = older
        .lines()
        .filter(|line| !line.starts_with("risk_model_version:"))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    let file_report = application::file_report(&older, "technical").unwrap();
    assert!(file_report.contains("- Risk Model: n/a"), "{file_report}");

    // Revision snapshots carry the label too.
    let (status, snap) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/snapshots"),
            Some(json!({"name": "matrix label"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snapshots: Vec<(String,)> =
        sqlx::query_as("SELECT snapshot_json FROM model_revisions WHERE model_id=? AND id IN (SELECT revision_id FROM model_snapshots WHERE model_id=?)")
            .bind(&model_id)
            .bind(&model_id)
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert!(!snapshots.is_empty());
    for (snapshot,) in &snapshots {
        assert!(
            snapshot.contains(r#""risk_model_version":"Org matrix@1.0.0""#),
            "{snapshot}"
        );
    }

    // Importing the export into another model does not change the organization's risk model.
    let target = seed_project_model(&app, &token, "Matrix report copy").await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import"),
            Some(json!({"content": yaml})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let defaults: Vec<&str> = models
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["is_default"] == true)
        .filter_map(|row| row["name"].as_str())
        .collect();
    assert!(defaults.contains(&"Org matrix"), "{models}");
    let body = technical!(target);
    assert!(body.contains("- Risk Model: Org matrix@1.0.0"), "{body}");
}

#[tokio::test]
async fn technical_report_names_the_current_default_risk_model_like_the_file_report() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    // The organization reads scores on a Likelihood x Impact matrix, and the model is analyzed
    // while that matrix is the default, so the analysis run records the matrix label.
    let (status, matrix) = app
        .json(
            "POST",
            "/api/v1/risk-models",
            Some(json!({"name": "Org matrix", "definition": {"method": "matrix"}, "is_default": true})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{matrix}");
    let model_id = seed_project_model(&app, &token, "Default changed after analysis").await;
    let (status, run) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["risk_model_version"], "Org matrix@1.0.0", "{run}");

    // The organization later moves to CVSS. Risks are banded and the release gate decides on
    // the CVSS ladder from now on.
    let (_, models) = app
        .json("GET", "/api/v1/risk-models", None, Some(&token))
        .await;
    let cvss_id = models
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "CVSS v3.1 base")
        .and_then(|row| row["id"].as_str())
        .unwrap()
        .to_string();
    let (status, switched) = app
        .json(
            "POST",
            &format!("/api/v1/risk-models/{cvss_id}/default"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{switched}");

    // The stored technical report, in Markdown and HTML, names the model that applies now.
    for (format, line) in [
        ("markdown", "- Risk Model: CVSS v3.1 base@1.0.0"),
        ("html", "Risk Model: CVSS v3.1 base@1.0.0"),
    ] {
        let (status, report) = app
            .json(
                "POST",
                &format!("/api/v1/threat-models/{model_id}/reports"),
                Some(json!({"kind": "technical", "format": format})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        let body = report["body"].as_str().unwrap_or("");
        assert!(body.contains(line), "{format}: {body}");
        assert!(
            !body.contains("Risk Model: Org matrix@1.0.0"),
            "{format}: {body}"
        );
    }

    // The file technical report of the same model names the same model.
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    let file_report = application::file_report(&yaml, "technical").unwrap();
    assert!(
        file_report.contains("- Risk Model: CVSS v3.1 base@1.0.0"),
        "{file_report}"
    );

    // The analysis run keeps the label it recorded; only the report stops reading it.
    let (_, runs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/analysis-runs"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(runs[0]["risk_model_version"], "Org matrix@1.0.0", "{runs}");
}

#[tokio::test]
async fn file_reports_name_the_latest_analysis_run_like_the_stored_reports() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();

    macro_rules! stored {
        ($model_id:expr, $kind:expr) => {{
            let (status, report) = app
                .json(
                    "POST",
                    &format!("/api/v1/threat-models/{}/reports", $model_id),
                    Some(json!({"kind": $kind, "format": "markdown"})),
                    Some(&token),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{report}");
            report["body"].as_str().unwrap_or("").to_string()
        }};
    }

    // Never analyzed: stored and file reports both leave analysis as n/a.
    let fresh = seed_project_model(&app, &token, "Analysis export fresh").await;
    let stored_tech = stored!(fresh, "technical");
    assert!(stored_tech.contains("- Rule Pack: n/a"), "{stored_tech}");
    assert!(stored_tech.contains("- Analysis Run: n/a"), "{stored_tech}");
    let stored_exec = stored!(fresh, "executive");
    assert!(
        stored_exec.contains("analysis n/a / packs n/a"),
        "{stored_exec}"
    );
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{fresh}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let fresh_yaml = String::from_utf8(bytes).unwrap();
    assert!(
        !fresh_yaml.contains("analysis:"),
        "never-analyzed export must omit analysis: {fresh_yaml}"
    );
    let file_tech = application::file_report(&fresh_yaml, "technical").unwrap();
    assert!(file_tech.contains("- Rule Pack: n/a"), "{file_tech}");
    assert!(file_tech.contains("- Analysis Run: n/a"), "{file_tech}");
    let file_exec = application::file_report(&fresh_yaml, "executive").unwrap();
    assert!(
        file_exec.contains("analysis n/a / packs n/a"),
        "{file_exec}"
    );

    // Analyzed: export carries the latest run, and file reports name the same values.
    let model_id = seed_project_model(&app, &token, "Analysis export analyzed").await;
    let example = include_str!("../examples/example-threat-model.yaml");
    let (status, imported) = app.import_and_commit(&token, &model_id, example).await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    let (status, first) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["status"], "succeeded", "{first}");
    let first_id = first["id"].as_str().unwrap().to_string();
    let first_pack = first["rule_pack_version"].as_str().unwrap().to_string();
    assert!(
        first_pack.contains("stride@"),
        "sdl kit packs: {first_pack}"
    );

    let stored_tech = stored!(model_id, "technical");
    assert!(
        stored_tech.contains(&format!("- Rule Pack: {first_pack}")),
        "{stored_tech}"
    );
    assert!(
        stored_tech.contains(&format!("- Analysis Run: {first_id}")),
        "{stored_tech}"
    );
    let stored_exec = stored!(model_id, "executive");
    assert!(
        stored_exec.contains(&format!("analysis {first_id} / packs {first_pack}")),
        "{stored_exec}"
    );

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(
        yaml.contains(&format!("id: {first_id}")) && yaml.contains("analysis:"),
        "{yaml}"
    );
    assert!(
        yaml.contains(&format!("rule_pack_version: {first_pack}")),
        "{yaml}"
    );
    let file_tech = application::file_report(&yaml, "technical").unwrap();
    assert!(
        file_tech.contains(&format!("- Rule Pack: {first_pack}")),
        "{file_tech}"
    );
    assert!(
        file_tech.contains(&format!("- Analysis Run: {first_id}")),
        "{file_tech}"
    );
    let file_exec = application::file_report(&yaml, "executive").unwrap();
    assert!(
        file_exec.contains(&format!("analysis {first_id} / packs {first_pack}")),
        "{file_exec}"
    );

    // Change the modeling kit and analyze again: the file report names the latest run's
    // pack, not an older candidate pack left from the earlier run.
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "web-api"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    let (status, second) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{model_id}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["status"], "succeeded", "{second}");
    let second_id = second["id"].as_str().unwrap().to_string();
    let second_pack = second["rule_pack_version"].as_str().unwrap().to_string();
    assert_ne!(second_id, first_id);
    assert!(
        second_pack.contains("web@"),
        "web-api kit packs: {second_pack}"
    );
    assert_ne!(second_pack, first_pack);

    let stored_tech = stored!(model_id, "technical");
    assert!(
        stored_tech.contains(&format!("- Rule Pack: {second_pack}")),
        "{stored_tech}"
    );
    assert!(
        stored_tech.contains(&format!("- Analysis Run: {second_id}")),
        "{stored_tech}"
    );
    assert!(
        !stored_tech.contains(&format!("- Analysis Run: {first_id}")),
        "{stored_tech}"
    );

    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml = String::from_utf8(bytes).unwrap();
    assert!(yaml.contains(&format!("id: {second_id}")), "{yaml}");
    assert!(
        yaml.contains(&format!("rule_pack_version: {second_pack}")),
        "{yaml}"
    );
    let file_tech = application::file_report(&yaml, "technical").unwrap();
    assert!(
        file_tech.contains(&format!("- Rule Pack: {second_pack}")),
        "{file_tech}"
    );
    assert!(
        file_tech.contains(&format!("- Analysis Run: {second_id}")),
        "{file_tech}"
    );
    assert!(
        !file_tech.contains(&format!("- Analysis Run: {first_id}")),
        "{file_tech}"
    );
    let file_exec = application::file_report(&yaml, "executive").unwrap();
    assert!(
        file_exec.contains(&format!("analysis {second_id} / packs {second_pack}")),
        "{file_exec}"
    );

    // Changing the kit without analyzing again leaves the stored and file reports on the
    // previous run's pack — not the kit's current pack selection.
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/threat-models/{model_id}"),
            Some(json!({"profile": "sdl"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    let stored_tech = stored!(model_id, "technical");
    assert!(
        stored_tech.contains(&format!("- Rule Pack: {second_pack}")),
        "{stored_tech}"
    );
    let (status, _, bytes) = app
        .bytes(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/export?format=yaml"),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let yaml_after_kit = String::from_utf8(bytes).unwrap();
    let file_tech = application::file_report(&yaml_after_kit, "technical").unwrap();
    assert!(
        file_tech.contains(&format!("- Rule Pack: {second_pack}")),
        "{file_tech}"
    );

    // An old file without the analysis field still prints n/a.
    let mut older = application::file_model(&yaml).unwrap();
    older.analysis = None;
    let older_yaml = serde_yaml::to_string(&older).unwrap();
    assert!(!older_yaml.contains("analysis:"), "{older_yaml}");
    let file_tech = application::file_report(&older_yaml, "technical").unwrap();
    assert!(file_tech.contains("- Rule Pack: n/a"), "{file_tech}");
    assert!(file_tech.contains("- Analysis Run: n/a"), "{file_tech}");
    let file_exec = application::file_report(&older_yaml, "executive").unwrap();
    assert!(
        file_exec.contains("analysis n/a / packs n/a"),
        "{file_exec}"
    );

    // Import does not invent analysis runs on the target model.
    let target = seed_project_model(&app, &token, "Analysis export copy").await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import"),
            Some(json!({"content": yaml})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("/api/v1/threat-models/{target}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, runs) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{target}/analysis-runs"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(runs.as_array().unwrap().len(), 0, "{runs}");
    let stored_tech = stored!(target, "technical");
    assert!(stored_tech.contains("- Rule Pack: n/a"), "{stored_tech}");
    assert!(stored_tech.contains("- Analysis Run: n/a"), "{stored_tech}");
}

#[tokio::test]
async fn inventory_classes_and_cia_survive_analysis_export_and_restore() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let model_id = seed_project_model(&app, &token, "Inventory round trip").await;
    let base = format!("/api/v1/threat-models/{model_id}");

    let fixture = json!({
        "schema_version": "1.0",
        "id": "inventory-source",
        "name": "Inventory round trip",
        "elements": [
            {"id": "inventory-svc", "type": "process", "name": "Service",
             "properties": {"internet_exposed": true}},
            {"id": "inventory-db", "type": "data_store", "name": "Database"}
        ],
        "flows": [
            {"id": "inventory-flow", "source_id": "inventory-svc", "target_id": "inventory-db",
             "protocol": "TCP", "encryption": {"enabled": false}}
        ],
        "assets": [
            {"id": "inventory-key", "name": "Database credential", "asset_class": "credential",
             "confidentiality": "high", "integrity": "medium", "availability": "low",
             "element_ids": ["inventory-svc"]},
            {"id": "inventory-plain", "name": "Unspecified asset"}
        ],
        "data": [
            {"id": "inventory-data", "name": "Customer records", "asset_class": "data",
             "confidentiality": "high", "integrity": "high", "availability": "medium",
             "element_ids": ["inventory-svc"]}
        ]
    });
    let (status, draft) = app
        .json(
            "POST",
            &format!("{base}/import"),
            Some(json!({"content": fixture.to_string()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["can_commit"], true, "{draft}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("{base}/import-draft/commit"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");

    let (status, exported) = app
        .json(
            "GET",
            &format!("{base}/export?format=json"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{exported}");
    let find = |rows: &Value, name: &str| -> Value {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {rows}"))
            .clone()
    };
    let fields = [
        "asset_class",
        "confidentiality",
        "integrity",
        "availability",
    ];
    for (collection, name, source) in [
        ("assets", "Database credential", &fixture["assets"][0]),
        ("data", "Customer records", &fixture["data"][0]),
    ] {
        let row = find(&exported[collection], name);
        for field in fields {
            assert_eq!(row[field], source[field], "{collection}.{field}: {row}");
        }
    }
    let plain = find(&exported["assets"], "Unspecified asset");
    for field in fields {
        assert!(plain.get(field).is_none(), "{plain}");
    }

    let (status, run) = app
        .json(
            "POST",
            &format!("{base}/analyze?wait=true"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    let (_, candidates) = app
        .json("GET", &format!("{base}/candidates"), None, Some(&token))
        .await;
    let rules: Vec<&str> = candidates
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["rule_id"].as_str())
        .collect();
    assert!(
        rules.contains(&"identity.credential-in-transit-unprotected"),
        "{candidates}"
    );
    assert!(
        rules.contains(&"stride.disclosure-restricted-data"),
        "{candidates}"
    );

    let data_id = find(&exported["data"], "Customer records")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let asset_id = find(&exported["assets"], "Database credential")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, changed) = app
        .json(
            "PATCH",
            &format!("/api/v1/data-objects/{data_id}"),
            Some(json!({"availability": "high"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");

    let (_, current) = app
        .json(
            "GET",
            &format!("{base}/export?format=json"),
            None,
            Some(&token),
        )
        .await;
    let (status, unchanged) = app
        .json(
            "POST",
            &format!("{base}/import"),
            Some(json!({"content": current.to_string()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert!(
        unchanged["diff"]["assets"]["changed"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{unchanged}"
    );
    assert!(
        unchanged["diff"]["data"]["changed"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{unchanged}"
    );

    let mut edited = current.clone();
    edited["assets"] = json!(current["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let mut row = row.clone();
            if row["name"] == "Database credential" {
                row["integrity"] = json!("high");
            }
            row
        })
        .collect::<Vec<_>>());
    let (status, diff) = app
        .json(
            "POST",
            &format!("{base}/import"),
            Some(json!({"content": edited.to_string()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{diff}");
    assert_eq!(
        diff["diff"]["assets"]["changed"].as_array().unwrap().len(),
        1,
        "{diff}"
    );

    let (status, snap) = app
        .json(
            "POST",
            &format!("{base}/snapshots"),
            Some(json!({"name": "inventory"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["id"].as_str().unwrap();
    let (status, changed) = app
        .json(
            "PATCH",
            &format!("/api/v1/assets/{asset_id}"),
            Some(json!({"asset_class": "service", "confidentiality": "low"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (status, changed) = app
        .json(
            "PATCH",
            &format!("/api/v1/data-objects/{data_id}"),
            Some(json!({"confidentiality": "low", "availability": "low"})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (status, restored) = app
        .json(
            "POST",
            &format!("/api/v1/snapshots/{snap_id}/restore"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{restored}");

    let (_, assets) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    let asset = find(&assets, "Database credential");
    for field in fields {
        assert_eq!(asset[field], fixture["assets"][0][field], "{assets}");
    }
    let (_, data) = app
        .json("GET", &format!("{base}/data-objects"), None, Some(&token))
        .await;
    let record = find(&data, "Customer records");
    assert_eq!(record["asset_class"], "data", "{data}");
    assert_eq!(record["confidentiality"], "high", "{data}");
    assert_eq!(record["integrity"], "high", "{data}");
    assert_eq!(record["availability"], "high", "{data}");

    let (status, second) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Inventory copy"})),
            Some(&token),
        )
        .await;
    assert!(status.is_success(), "{second}");
    let second_id = second["id"].as_str().unwrap();
    let (_, target) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{second_id}/threat-models"),
            Some(json!({"name": "Copy"})),
            Some(&token),
        )
        .await;
    let target = format!("/api/v1/threat-models/{}", target["id"].as_str().unwrap());
    let (_, exported) = app
        .json(
            "GET",
            &format!("{base}/export?format=json"),
            None,
            Some(&token),
        )
        .await;
    let (status, draft) = app
        .json(
            "POST",
            &format!("{target}/import"),
            Some(json!({"content": exported.to_string()})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let (status, committed) = app
        .json(
            "POST",
            &format!("{target}/import-draft/commit"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    let (_, copied) = app
        .json("GET", &format!("{target}/assets"), None, Some(&token))
        .await;
    let copied = find(&copied, "Database credential");
    for field in fields {
        assert_eq!(copied[field], fixture["assets"][0][field]);
    }
    let (_, copied) = app
        .json("GET", &format!("{target}/data-objects"), None, Some(&token))
        .await;
    let copied = find(&copied, "Customer records");
    assert_eq!(copied["asset_class"], "data");
    assert_eq!(copied["confidentiality"], "high");
    assert_eq!(copied["integrity"], "high");
    assert_eq!(copied["availability"], "high");
}

#[tokio::test]
async fn sbom_import_into_populated_model_is_additive_for_cyclonedx_and_spdx() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "SBOM", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({
                "name": "Populated model",
                "description": "keep description",
                "environment": "production",
                "profile": "sdl"
            })),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap().to_string();
    let base = format!("/api/v1/threat-models/{model_id}");

    let (status, arch) = app
        .json(
            "PUT",
            &format!("{base}/architecture"),
            Some(json!({
                "elements": [{
                    "id": "user-api",
                    "type": "process",
                    "name": "User API",
                    "position": {"x": 40.0, "y": 80.0}
                }],
                "flows": [{
                    "id": "flow-1",
                    "source_id": "user-api",
                    "target_id": "user-api",
                    "name": "loop"
                }],
                "boundaries": [{
                    "id": "tb-1",
                    "name": "Corp",
                    "member_ids": ["user-api"],
                    "position": {"x": 0.0, "y": 0.0}
                }]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{arch}");

    let (status, manual) = app
        .json(
            "POST",
            &format!("{base}/assets"),
            Some(json!({
                "name": "Manual vault",
                "classification": "secret",
                "confidentiality": "high",
                "integrity": "high",
                "availability": "low",
                "asset_class": "credential"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{manual}");
    let manual_id = manual["id"].as_str().unwrap().to_string();

    let (status, data) = app
        .json(
            "POST",
            &format!("{base}/data-objects"),
            Some(json!({
                "name": "Customer PII",
                "classification": "pii",
                "sensitivity": "high"
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{data}");
    let data_id = data["id"].as_str().unwrap().to_string();

    // Unrelated row that reuses a CycloneDX component id — must not be overwritten.
    let org: String =
        threat_forge::sql_scalar!("SELECT organization_id FROM threat_models WHERE id=?",)
            .bind(&model_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    let ts = threat_forge::ids::now();
    threat_forge::sql!(
        "INSERT INTO assets (id, organization_id, model_id, name, description, classification, asset_class, confidentiality, integrity, availability, properties_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
    )
    .bind("pkg-cargo-serde-1-0-0")
    .bind(&org)
    .bind(&model_id)
    .bind("Unrelated serde name collision")
    .bind(Option::<String>::None)
    .bind(Option::<String>::None)
    .bind(Option::<String>::None)
    .bind(Option::<String>::None)
    .bind(Option::<String>::None)
    .bind(Option::<String>::None)
    .bind(&ts)
    .bind(&ts)
    .execute(&app.pool)
    .await
    .unwrap();

    let cyclonedx = include_str!("fixtures/cyclonedx-min.json");
    let (status, draft) = app
        .json(
            "POST",
            &format!("{base}/import"),
            Some(json!({ "content": cyclonedx })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    assert_eq!(draft["format"], "cyclonedx", "{draft}");
    assert_eq!(draft["summary"]["elements"].as_u64().unwrap(), 1, "{draft}");
    let removed_elements = draft["diff"]["elements"]["removed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        removed_elements.is_empty(),
        "preview must not claim architecture removal: {draft}"
    );
    let removed_assets = draft["diff"]["assets"]["removed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        removed_assets.is_empty(),
        "preview must not remove existing assets: {draft}"
    );

    let (status, committed) = app
        .json(
            "POST",
            &format!("{base}/import-draft/commit"),
            Some(json!({})),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert!(
        committed["elements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|el| el["id"] == "user-api"),
        "{committed}"
    );
    assert_eq!(
        committed["elements"].as_array().unwrap().len(),
        1,
        "{committed}"
    );
    assert_eq!(
        committed["flows"].as_array().unwrap().len(),
        1,
        "{committed}"
    );
    assert_eq!(
        committed["boundaries"].as_array().unwrap().len(),
        1,
        "{committed}"
    );

    let (_, model_after) = app.json("GET", &base, None, Some(&token)).await;
    assert_eq!(model_after["name"], "Populated model", "{model_after}");
    assert_eq!(
        model_after["description"], "keep description",
        "{model_after}"
    );
    assert_eq!(model_after["environment"], "production", "{model_after}");

    let (_, assets) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    let rows = assets.as_array().unwrap();
    assert!(
        rows.iter().any(|row| row["id"] == manual_id),
        "manual asset must remain: {assets}"
    );
    assert!(
        rows.iter().any(|row| {
            row["id"] == "pkg-cargo-serde-1-0-0" && row["name"] == "Unrelated serde name collision"
        }),
        "unrelated id collision must not be overwritten: {assets}"
    );
    assert!(
        rows.iter().any(|row| {
            if !row["name"].as_str().unwrap_or("").starts_with("serde")
                || row["id"] == "pkg-cargo-serde-1-0-0"
            {
                return false;
            }
            let props: Value =
                serde_json::from_str(row["properties_json"].as_str().unwrap()).unwrap();
            props["bom_ref"] == "pkg:cargo/serde@1.0.0"
        }),
        "SBOM component must be inserted under a fresh id: {assets}"
    );
    let (_, data_objects) = app
        .json("GET", &format!("{base}/data-objects"), None, Some(&token))
        .await;
    assert!(
        data_objects
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == data_id),
        "{data_objects}"
    );

    // Edit the imported serde asset, then reimport the same SBOM — no duplicate, edits kept.
    let serde_row = rows
        .iter()
        .find(|row| {
            row["name"].as_str().unwrap_or("").starts_with("serde")
                && row["id"] != "pkg-cargo-serde-1-0-0"
        })
        .unwrap();
    let serde_id = serde_row["id"].as_str().unwrap();
    let (status, patched) = app
        .json(
            "PATCH",
            &format!("/api/v1/assets/{serde_id}"),
            Some(json!({
                "classification": "restricted",
                "confidentiality": "high",
                "integrity": "high",
                "availability": "medium",
                "element_ids": ["user-api"]
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");

    let before_count = rows.len();
    let (status, again) = app.import_and_commit(&token, &model_id, cyclonedx).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let (_, assets2) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    assert_eq!(
        assets2.as_array().unwrap().len(),
        before_count,
        "reimport must not duplicate SBOM components: {assets2}"
    );
    let serde_again = assets2
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == serde_id)
        .unwrap();
    assert_eq!(serde_again["classification"], "restricted", "{serde_again}");
    assert_eq!(serde_again["confidentiality"], "high", "{serde_again}");
    let props: Value =
        serde_json::from_str(serde_again["properties_json"].as_str().unwrap()).unwrap();
    assert_eq!(props["element_ids"], json!(["user-api"]), "{serde_again}");

    // Drop one component from a newer SPDX document: previous SBOM assets are retained.
    let spdx = include_str!("fixtures/spdx-min.json");
    let (status, spdx_commit) = app.import_and_commit(&token, &model_id, spdx).await;
    assert_eq!(status, StatusCode::OK, "{spdx_commit}");
    let (_, assets3) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    assert!(
        assets3
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == serde_id),
        "absent-from-newer-SBOM components are retained: {assets3}"
    );
    assert!(
        assets3.as_array().unwrap().iter().any(|row| {
            if row["name"].as_str().unwrap_or("").starts_with("shop-api") {
                return true;
            }
            let props: Value =
                serde_json::from_str(row["properties_json"].as_str().unwrap_or("{}"))
                    .unwrap_or(json!({}));
            props["spdx_id"] == "SPDXRef-Package-app"
        }),
        "SPDX packages are added: {assets3}"
    );
    let (_, model_final) = app.json("GET", &base, None, Some(&token)).await;
    assert_eq!(model_final["name"], "Populated model", "{model_final}");
    let (_, arch_final) = app
        .json("GET", &format!("{base}/architecture"), None, Some(&token))
        .await;
    assert_eq!(
        arch_final["elements"].as_array().unwrap().len(),
        1,
        "{arch_final}"
    );
    assert_eq!(
        arch_final["elements"][0]["position_x"], 40.0,
        "{arch_final}"
    );
}

#[tokio::test]
async fn sbom_import_into_empty_model_still_applies_full_draft() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "Empty SBOM", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({"name": "Blank", "environment": "dev", "profile": "sdl"})),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let cyclonedx = include_str!("fixtures/cyclonedx-min.json");
    let (status, committed) = app.import_and_commit(&token, model_id, cyclonedx).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert!(
        !committed["elements"].as_array().unwrap().is_empty(),
        "empty model still receives light architecture: {committed}"
    );
    let (_, model_after) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}"),
            None,
            Some(&token),
        )
        .await;
    assert_ne!(model_after["name"], "Blank", "{model_after}");
    let (_, assets) = app
        .json(
            "GET",
            &format!("/api/v1/threat-models/{model_id}/assets"),
            None,
            Some(&token),
        )
        .await;
    assert!(assets.as_array().unwrap().len() >= 2, "{assets}");
}

#[tokio::test]
async fn sbom_reimport_without_bom_ref_does_not_duplicate() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "NoBomRef", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();
    let (_, model) = app
        .json(
            "POST",
            &format!("/api/v1/projects/{project_id}/threat-models"),
            Some(json!({
                "name": "Keep name",
                "environment": "production",
                "profile": "sdl"
            })),
            Some(&token),
        )
        .await;
    let model_id = model["id"].as_str().unwrap();
    let base = format!("/api/v1/threat-models/{model_id}");
    let (status, _) = app
        .json(
            "PUT",
            &format!("{base}/architecture"),
            Some(json!({
                "elements": [{"id": "api", "type": "process", "name": "API"}],
                "flows": [],
                "boundaries": []
            })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let doc = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "components": [
        { "type": "library", "name": "lonely", "version": "9.9.9" }
      ]
    }"#;
    let (status, first) = app.import_and_commit(&token, model_id, doc).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (_, assets1) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    let rows1 = assets1.as_array().unwrap();
    assert_eq!(rows1.len(), 1, "{assets1}");
    let props: Value = serde_json::from_str(rows1[0]["properties_json"].as_str().unwrap()).unwrap();
    assert_eq!(props["bom_ref"], "");
    assert!(
        props["component_uid"]
            .as_str()
            .unwrap_or("")
            .starts_with("cdx-"),
        "{props}"
    );

    let (status, second) = app.import_and_commit(&token, model_id, doc).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let (_, assets2) = app
        .json("GET", &format!("{base}/assets"), None, Some(&token))
        .await;
    assert_eq!(
        assets2.as_array().unwrap().len(),
        1,
        "reimport without bom-ref must not duplicate: {assets2}"
    );
    let (_, model_after) = app.json("GET", &base, None, Some(&token)).await;
    assert_eq!(model_after["name"], "Keep name", "{model_after}");
}

#[tokio::test]
async fn sbom_reimport_preserves_asset_classes_properties_and_legacy_ids() {
    let mut app = TestApp::spawn().await;
    app.setup().await;
    let token = app.token.clone();
    let (_, project) = app
        .json(
            "POST",
            "/api/v1/projects",
            Some(json!({"name": "SBOM preservation", "description": ""})),
            Some(&token),
        )
        .await;
    let project_id = project["id"].as_str().unwrap();

    let docs = [
        (
            "cyclonedx",
            json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"bom-ref": "identified", "type": "library", "name": "identified"},
                    {"type": "library", "name": "legacy", "version": "1.0"},
                    {"type": "library", "name": "remapped", "version": "2.0"}
                ]
            }),
        ),
        (
            "spdx",
            json!({
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [
                    {"SPDXID": "SPDXRef-identified", "name": "identified"},
                    {"name": "legacy", "versionInfo": "1.0"},
                    {"name": "remapped", "versionInfo": "2.0"}
                ]
            }),
        ),
    ];

    for (format, doc) in docs {
        let (_, model) = app
            .json(
                "POST",
                &format!("/api/v1/projects/{project_id}/threat-models"),
                Some(json!({"name": format, "environment": "production", "profile": "sdl"})),
                Some(&token),
            )
            .await;
        let model_id = model["id"].as_str().unwrap();
        let base = format!("/api/v1/threat-models/{model_id}");
        let content = doc.to_string();
        let (status, first) = app.import_and_commit(&token, model_id, &content).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (_, assets) = app
            .json("GET", &format!("{base}/assets"), None, Some(&token))
            .await;
        assert_eq!(assets.as_array().unwrap().len(), 3, "{assets}");

        let mut expected = std::collections::BTreeMap::new();
        for row in assets.as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            let mut id = row["id"].as_str().unwrap().to_string();
            let mut props: Value =
                serde_json::from_str(row["properties_json"].as_str().unwrap()).unwrap();
            props["owner_note"] = json!("keep this annotation");
            if !name.starts_with("identified") {
                props.as_object_mut().unwrap().remove("component_uid");
            }
            if name.starts_with("remapped") {
                let new_id = format!("{format}-legacy-remapped");
                threat_forge::sql!("UPDATE assets SET id=? WHERE id=?")
                    .bind(&new_id)
                    .bind(&id)
                    .execute(&app.pool)
                    .await
                    .unwrap();
                id = new_id;
            }
            threat_forge::sql!("UPDATE assets SET properties_json=? WHERE id=?")
                .bind(props.to_string())
                .bind(&id)
                .execute(&app.pool)
                .await
                .unwrap();
            let (status, patched) = app
                .json(
                    "PATCH",
                    &format!("/api/v1/assets/{id}"),
                    Some(json!({"asset_class": "credential", "confidentiality": "high"})),
                    Some(&token),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{patched}");
            expected.insert(name.to_string(), id);
        }

        for _ in 0..2 {
            let (status, committed) = app.import_and_commit(&token, model_id, &content).await;
            assert_eq!(status, StatusCode::OK, "{committed}");
            let (_, after) = app
                .json("GET", &format!("{base}/assets"), None, Some(&token))
                .await;
            let rows = after.as_array().unwrap();
            assert_eq!(rows.len(), 3, "{format}: {after}");
            for row in rows {
                let name = row["name"].as_str().unwrap();
                assert_eq!(row["id"].as_str().unwrap(), expected[name], "{row}");
                assert_eq!(row["asset_class"], "credential", "{row}");
                assert_eq!(row["confidentiality"], "high", "{row}");
                let props: Value =
                    serde_json::from_str(row["properties_json"].as_str().unwrap()).unwrap();
                assert_eq!(props["owner_note"], "keep this annotation", "{row}");
                assert!(props["component_uid"].is_string(), "{row}");
            }
        }
    }
}
