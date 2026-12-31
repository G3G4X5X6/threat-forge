//! Issue tracker integrations (Jira / GitLab).
//!
//! Credentials stay as `secret_ref` names. The runtime resolves
//! `THREAT_FORGE_SECRET_<REF>` from the environment and never logs the value.
//! HTTP is behind [`IssueHttp`] so tests inject a stub and never touch the network.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

type SecretResolver = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct IssueCreateRequest {
    pub kind: String,
    pub base_url: String,
    pub project_key: Option<String>,
    pub secret: String,
    pub summary: String,
    pub description: String,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CreatedIssue {
    pub key: String,
    pub url: String,
    pub raw: Value,
}

#[derive(Debug, Clone)]
pub enum IssueClientError {
    MissingCredential(String),
    Remote(String),
    Unsupported(String),
}

impl std::fmt::Display for IssueClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCredential(r) => write!(
                f,
                "credential for secret_ref `{r}` is not available; set THREAT_FORGE_SECRET_{} or keep using dry-run",
                env_key_suffix(r)
            ),
            Self::Remote(msg) => write!(f, "issue tracker request failed: {msg}"),
            Self::Unsupported(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for IssueClientError {}

/// HTTP boundary used by the live issue client. Tests supply a stub.
#[async_trait]
pub trait IssueHttp: Send + Sync {
    async fn request_json(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Value,
    ) -> Result<(u16, Value), String>;
}

/// Production HTTP using reqwest. Never logs Authorization headers or bodies that may
/// carry tokens beyond what the caller already redacts.
pub struct ReqwestIssueHttp {
    client: reqwest::Client,
}

impl Default for ReqwestIssueHttp {
    fn default() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }
}

#[async_trait]
impl IssueHttp for ReqwestIssueHttp {
    async fn request_json(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Value,
    ) -> Result<(u16, Value), String> {
        let mut req = match method.to_ascii_uppercase().as_str() {
            "POST" => self.client.post(url),
            "PUT" => self.client.put(url),
            other => return Err(format!("unsupported HTTP method {other}")),
        };
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let response = req.json(&body).send().await.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let text = response.text().await.map_err(|e| e.to_string())?;
        let value = if text.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }))
        };
        Ok((status, value))
    }
}

#[derive(Clone)]
pub struct IssueClient {
    http: Arc<dyn IssueHttp>,
    /// Optional override for tests: map secret_ref -> secret value.
    secrets: SecretResolver,
}

impl Default for IssueClient {
    fn default() -> Self {
        Self::with_http(Arc::new(ReqwestIssueHttp::default()))
    }
}

impl IssueClient {
    pub fn with_http(http: Arc<dyn IssueHttp>) -> Self {
        Self {
            http,
            secrets: Arc::new(|reference| std::env::var(env_var_name(reference)).ok()),
        }
    }

    pub fn with_http_and_secrets(http: Arc<dyn IssueHttp>, secrets: SecretResolver) -> Self {
        Self { http, secrets }
    }

    pub fn resolve_secret(
        &self,
        secret_ref: Option<&str>,
    ) -> Result<(String, String), IssueClientError> {
        let reference = secret_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| IssueClientError::MissingCredential("(none)".into()))?;
        let value = (self.secrets)(reference).filter(|s| !s.trim().is_empty());
        match value {
            Some(secret) => Ok((reference.to_string(), secret)),
            None => Err(IssueClientError::MissingCredential(reference.to_string())),
        }
    }

    pub async fn create_issue(
        &self,
        secret_ref: Option<&str>,
        mut req: IssueCreateRequest,
    ) -> Result<CreatedIssue, IssueClientError> {
        let (_ref_name, secret) = self.resolve_secret(secret_ref)?;
        req.secret = secret;
        req.base_url = req.base_url.trim_end_matches('/').to_string();
        if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) {
            return Err(IssueClientError::Unsupported(
                "connector base_url must start with http:// or https://".into(),
            ));
        }
        match req.kind.as_str() {
            "jira" => self.create_jira(req).await,
            "gitlab" => self.create_gitlab(req).await,
            other => Err(IssueClientError::Unsupported(format!(
                "unsupported connector kind {other}"
            ))),
        }
    }

    async fn create_jira(&self, req: IssueCreateRequest) -> Result<CreatedIssue, IssueClientError> {
        let project = req.project_key.filter(|s| !s.is_empty()).ok_or_else(|| {
            IssueClientError::Unsupported("jira connector requires project_key".into())
        })?;
        let url = format!("{}/rest/api/2/issue", req.base_url);
        let body = json!({
            "fields": {
                "project": { "key": project },
                "summary": req.summary,
                "description": req.description,
                "issuetype": { "name": "Task" },
                "labels": req.labels,
            }
        });
        let headers = vec![
            ("Authorization".into(), format!("Bearer {}", req.secret)),
            ("Accept".into(), "application/json".into()),
            ("Content-Type".into(), "application/json".into()),
        ];
        let (status, value) = self
            .http
            .request_json("POST", &url, headers, body)
            .await
            .map_err(IssueClientError::Remote)?;
        if !(200..300).contains(&status) {
            // Never echo response bodies that might reflect auth failures with tokens.
            return Err(IssueClientError::Remote(format!(
                "jira returned HTTP {status}"
            )));
        }
        let key = value
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if key.is_empty() {
            return Err(IssueClientError::Remote(
                "jira response missing issue key".into(),
            ));
        }
        let url = value
            .pointer("/self")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}/browse/{key}", req.base_url));
        Ok(CreatedIssue {
            key,
            url,
            raw: json!({ "id": value.get("id"), "key": value.get("key") }),
        })
    }

    async fn create_gitlab(
        &self,
        req: IssueCreateRequest,
    ) -> Result<CreatedIssue, IssueClientError> {
        let project = req.project_key.filter(|s| !s.is_empty()).ok_or_else(|| {
            IssueClientError::Unsupported(
                "gitlab connector requires project_key (project id or path)".into(),
            )
        })?;
        let encoded = urlencoding_path(&project);
        let url = format!("{}/api/v4/projects/{encoded}/issues", req.base_url);
        let body = json!({
            "title": req.summary,
            "description": req.description,
            "labels": req.labels.join(","),
        });
        let headers = vec![
            ("PRIVATE-TOKEN".into(), req.secret),
            ("Content-Type".into(), "application/json".into()),
        ];
        let (status, value) = self
            .http
            .request_json("POST", &url, headers, body)
            .await
            .map_err(IssueClientError::Remote)?;
        if !(200..300).contains(&status) {
            return Err(IssueClientError::Remote(format!(
                "gitlab returned HTTP {status}"
            )));
        }
        let iid = value
            .get("iid")
            .and_then(|v| v.as_i64().or_else(|| v.as_u64().map(|n| n as i64)))
            .map(|n| n.to_string())
            .unwrap_or_default();
        if iid.is_empty() {
            return Err(IssueClientError::Remote(
                "gitlab response missing issue iid".into(),
            ));
        }
        let web_url = value
            .get("web_url")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}/-/issues/{iid}", req.base_url));
        Ok(CreatedIssue {
            key: format!("#{iid}"),
            url: web_url,
            raw: json!({ "iid": value.get("iid"), "id": value.get("id") }),
        })
    }
}

pub fn env_var_name(secret_ref: &str) -> String {
    format!("THREAT_FORGE_SECRET_{}", env_key_suffix(secret_ref))
}

fn env_key_suffix(secret_ref: &str) -> String {
    secret_ref
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn urlencoding_path(value: &str) -> String {
    // Encode each path segment so `group/project` becomes `group%2Fproject`.
    value
        .split('/')
        .map(|part| {
            let mut out = String::new();
            for b in part.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        out.push(b as char)
                    }
                    _ => out.push_str(&format!("%{b:02X}")),
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("%2F")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct StubHttp {
        calls: Mutex<Vec<(String, String, Value)>>,
        response: Mutex<(u16, Value)>,
    }

    #[async_trait]
    impl IssueHttp for StubHttp {
        async fn request_json(
            &self,
            method: &str,
            url: &str,
            _headers: Vec<(String, String)>,
            body: Value,
        ) -> Result<(u16, Value), String> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), url.to_string(), body));
            Ok(self.response.lock().unwrap().clone())
        }
    }

    #[tokio::test]
    async fn missing_secret_returns_clear_error() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((201, json!({}))),
        });
        let client = IssueClient::with_http_and_secrets(http.clone(), Arc::new(|_| None));
        let err = client
            .create_issue(
                Some("jira-token"),
                IssueCreateRequest {
                    kind: "jira".into(),
                    base_url: "https://jira.example".into(),
                    project_key: Some("SEC".into()),
                    secret: String::new(),
                    summary: "title".into(),
                    description: "body".into(),
                    labels: vec!["threat-forge".into()],
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, IssueClientError::MissingCredential(_)));
        assert!(http.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn jira_create_uses_stub_and_returns_link() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((
                201,
                json!({"key": "SEC-9", "id": "10001", "self": "https://jira.example/rest/api/2/issue/10001"}),
            )),
        });
        let client = IssueClient::with_http_and_secrets(
            http.clone(),
            Arc::new(|r| {
                if r == "jira-token" {
                    Some("secret-value".into())
                } else {
                    None
                }
            }),
        );
        let created = client
            .create_issue(
                Some("jira-token"),
                IssueCreateRequest {
                    kind: "jira".into(),
                    base_url: "https://jira.example".into(),
                    project_key: Some("SEC".into()),
                    secret: String::new(),
                    summary: "Finding title".into(),
                    description: "desc".into(),
                    labels: vec!["threat-forge".into(), "finding".into()],
                },
            )
            .await
            .unwrap();
        assert_eq!(created.key, "SEC-9");
        assert!(created.url.contains("jira.example"));
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "POST");
        assert!(calls[0].1.ends_with("/rest/api/2/issue"));
    }

    #[tokio::test]
    async fn gitlab_create_uses_stub() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((
                201,
                json!({"iid": 42, "id": 7, "web_url": "https://gitlab.example/g/p/-/issues/42"}),
            )),
        });
        let client =
            IssueClient::with_http_and_secrets(http, Arc::new(|_| Some("glpat-test".into())));
        let created = client
            .create_issue(
                Some("gl-token"),
                IssueCreateRequest {
                    kind: "gitlab".into(),
                    base_url: "https://gitlab.example".into(),
                    project_key: Some("group/project".into()),
                    secret: String::new(),
                    summary: "Remediation".into(),
                    description: "fix it".into(),
                    labels: vec!["threat-forge".into()],
                },
            )
            .await
            .unwrap();
        assert_eq!(created.key, "#42");
        assert!(created.url.ends_with("/issues/42"));
    }

    #[test]
    fn env_var_name_normalizes_ref() {
        assert_eq!(
            env_var_name("jira/prod token"),
            "THREAT_FORGE_SECRET_JIRA_PROD_TOKEN"
        );
    }
}
