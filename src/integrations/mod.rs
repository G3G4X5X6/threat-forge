//! Issue tracker integrations (Jira / GitLab).
//!
//! Credentials stay as `secret_ref` names. The runtime resolves
//! `THREAT_FORGE_SECRET_<REF>` from the environment and never logs the value.
//! HTTP is behind [`IssueHttp`] so tests inject a stub and never touch the network.
//!
//! Remote request URLs are always built from the connector `base_url` plus a validated
//! issue identifier. Stored reference URLs are never used as request targets.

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
pub struct IssueUpdateRequest {
    pub kind: String,
    pub base_url: String,
    pub project_key: Option<String>,
    pub secret: String,
    pub summary: String,
    pub description: String,
    /// Validated issue key (Jira) or iid (GitLab), never a raw URL.
    pub issue_id: String,
}

#[derive(Debug, Clone)]
pub struct CreatedIssue {
    pub key: String,
    pub url: String,
    pub raw: Value,
}

#[derive(Debug, Clone)]
pub struct UpdatedIssue {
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

    fn prepare_base(base_url: &str) -> Result<String, IssueClientError> {
        let base = base_url.trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(IssueClientError::Unsupported(
                "connector base_url must start with http:// or https://".into(),
            ));
        }
        Ok(base)
    }

    pub async fn create_issue(
        &self,
        secret_ref: Option<&str>,
        mut req: IssueCreateRequest,
    ) -> Result<CreatedIssue, IssueClientError> {
        let (_ref_name, secret) = self.resolve_secret(secret_ref)?;
        req.secret = secret;
        req.base_url = Self::prepare_base(&req.base_url)?;
        match req.kind.as_str() {
            "jira" => self.create_jira(req).await,
            "gitlab" => self.create_gitlab(req).await,
            other => Err(IssueClientError::Unsupported(format!(
                "unsupported connector kind {other}"
            ))),
        }
    }

    pub async fn update_issue(
        &self,
        secret_ref: Option<&str>,
        mut req: IssueUpdateRequest,
    ) -> Result<UpdatedIssue, IssueClientError> {
        let (_ref_name, secret) = self.resolve_secret(secret_ref)?;
        req.secret = secret;
        req.base_url = Self::prepare_base(&req.base_url)?;
        match req.kind.as_str() {
            "jira" => self.update_jira(req).await,
            "gitlab" => self.update_gitlab(req).await,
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
        // Always store the user-facing browse URL. Never prefer Jira's REST `self` link.
        let browse = jira_browse_url(&req.base_url, &key);
        Ok(CreatedIssue {
            key,
            url: browse,
            raw: json!({ "id": value.get("id"), "key": value.get("key") }),
        })
    }

    async fn update_jira(&self, req: IssueUpdateRequest) -> Result<UpdatedIssue, IssueClientError> {
        let issue_id = validate_jira_issue_id(&req.issue_id)?;
        // Construct from connector base only — never call a stored/arbitrary URL.
        let url = format!("{}/rest/api/2/issue/{issue_id}", req.base_url);
        let body = json!({
            "fields": {
                "summary": req.summary,
                "description": req.description,
            }
        });
        let headers = vec![
            ("Authorization".into(), format!("Bearer {}", req.secret)),
            ("Accept".into(), "application/json".into()),
            ("Content-Type".into(), "application/json".into()),
        ];
        let (status, value) = self
            .http
            .request_json("PUT", &url, headers, body)
            .await
            .map_err(IssueClientError::Remote)?;
        if !(200..300).contains(&status) {
            return Err(IssueClientError::Remote(format!(
                "jira returned HTTP {status}"
            )));
        }
        let display_key = jira_display_key(&issue_id);
        let browse = if looks_like_jira_key(&issue_id) {
            jira_browse_url(&req.base_url, &issue_id)
        } else {
            // Numeric REST id: keep a stable URL under the connector base without inventing a key.
            format!("{}/rest/api/2/issue/{issue_id}", req.base_url)
        };
        Ok(UpdatedIssue {
            key: display_key,
            url: browse,
            raw: value,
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

    async fn update_gitlab(
        &self,
        req: IssueUpdateRequest,
    ) -> Result<UpdatedIssue, IssueClientError> {
        let project = req.project_key.filter(|s| !s.is_empty()).ok_or_else(|| {
            IssueClientError::Unsupported(
                "gitlab connector requires project_key (project id or path)".into(),
            )
        })?;
        let iid = validate_gitlab_issue_iid(&req.issue_id)?;
        let encoded = urlencoding_path(&project);
        let url = format!("{}/api/v4/projects/{encoded}/issues/{iid}", req.base_url);
        // Title and description only — do not touch labels or workflow state.
        let body = json!({
            "title": req.summary,
            "description": req.description,
        });
        let headers = vec![
            ("PRIVATE-TOKEN".into(), req.secret),
            ("Content-Type".into(), "application/json".into()),
        ];
        let (status, value) = self
            .http
            .request_json("PUT", &url, headers, body)
            .await
            .map_err(IssueClientError::Remote)?;
        if !(200..300).contains(&status) {
            return Err(IssueClientError::Remote(format!(
                "gitlab returned HTTP {status}"
            )));
        }
        let web_url = value
            .get("web_url")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}/-/issues/{iid}", req.base_url));
        Ok(UpdatedIssue {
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

pub fn jira_browse_url(base_url: &str, key: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    format!("{base}/browse/{key}")
}

fn looks_like_jira_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    let mut i = 0;
    if !(bytes[i].is_ascii_alphabetic()) {
        return false;
    }
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric()) {
        i += 1;
    }
    if i == 0 || i >= bytes.len() || bytes[i] != b'-' {
        return false;
    }
    i += 1;
    if i >= bytes.len() {
        return false;
    }
    let digits = &bytes[i..];
    !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit())
}

fn looks_like_jira_numeric_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

pub fn validate_jira_issue_id(raw: &str) -> Result<String, IssueClientError> {
    let id = raw.trim();
    if looks_like_jira_key(id) || looks_like_jira_numeric_id(id) {
        return Ok(id.to_string());
    }
    Err(IssueClientError::Unsupported(format!(
        "invalid jira issue identifier `{raw}`"
    )))
}

pub fn validate_gitlab_issue_iid(raw: &str) -> Result<String, IssueClientError> {
    let id = raw.trim().trim_start_matches('#');
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(id.to_string());
    }
    Err(IssueClientError::Unsupported(format!(
        "invalid gitlab issue iid `{raw}`"
    )))
}

fn jira_display_key(issue_id: &str) -> String {
    issue_id.to_string()
}

/// Whether a stored reference URL belongs to the connector base (same origin prefix).
pub fn url_belongs_to_connector(url: &str, base_url: &str) -> bool {
    let url = url.trim();
    let base = base_url.trim().trim_end_matches('/');
    if url.is_empty() || base.is_empty() {
        return false;
    }
    if url == base {
        return true;
    }
    url.starts_with(&format!("{base}/"))
}

/// Extract a Jira issue id/key from a stored link or reference title.
/// Supports browse URLs, legacy REST `self` links, and titles like `SEC-9 (jira)`.
pub fn resolve_jira_issue_id(
    url: Option<&str>,
    title: Option<&str>,
) -> Result<String, IssueClientError> {
    if let Some(url) = url {
        if let Some(key) = extract_jira_browse_key(url) {
            return validate_jira_issue_id(&key);
        }
        if let Some(id) = extract_jira_rest_id(url) {
            return validate_jira_issue_id(&id);
        }
    }
    if let Some(title) = title {
        if let Some(key) = extract_title_issue_key(title, "jira") {
            return validate_jira_issue_id(&key);
        }
    }
    Err(IssueClientError::Unsupported(
        "could not resolve jira issue id from the linked reference".into(),
    ))
}

/// Extract a GitLab issue iid from a stored link or reference title (`#42 (gitlab)`).
pub fn resolve_gitlab_issue_iid(
    url: Option<&str>,
    title: Option<&str>,
) -> Result<String, IssueClientError> {
    if let Some(url) = url {
        if let Some(iid) = extract_gitlab_iid(url) {
            return validate_gitlab_issue_iid(&iid);
        }
    }
    if let Some(title) = title {
        if let Some(key) = extract_title_issue_key(title, "gitlab") {
            return validate_gitlab_issue_iid(&key);
        }
    }
    Err(IssueClientError::Unsupported(
        "could not resolve gitlab issue iid from the linked reference".into(),
    ))
}

fn extract_jira_browse_key(url: &str) -> Option<String> {
    let marker = "/browse/";
    let idx = url.find(marker)?;
    let rest = &url[idx + marker.len()..];
    let key = rest.split(['?', '#', '/']).next()?.trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

fn extract_jira_rest_id(url: &str) -> Option<String> {
    // .../rest/api/2/issue/<id-or-key> or .../rest/api/3/issue/<id-or-key>
    let marker = "/rest/api/";
    let idx = url.find(marker)?;
    let after = &url[idx + marker.len()..];
    let mut parts = after.split('/');
    let _version = parts.next()?;
    if parts.next()? != "issue" {
        return None;
    }
    let id = parts.next()?.split(['?', '#']).next()?.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn extract_gitlab_iid(url: &str) -> Option<String> {
    let marker = "/-/issues/";
    let idx = url.find(marker)?;
    let rest = &url[idx + marker.len()..];
    let iid = rest.split(['?', '#', '/']).next()?.trim();
    if iid.is_empty() {
        None
    } else {
        Some(iid.to_string())
    }
}

fn extract_title_issue_key(title: &str, kind: &str) -> Option<String> {
    let suffix = format!(" ({kind})");
    let trimmed = title.trim();
    if !trimmed.ends_with(&suffix) {
        return None;
    }
    let key = trimmed[..trimmed.len() - suffix.len()].trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

/// True when a model reference looks like an issue link created for this connector kind.
pub fn is_connector_issue_reference(
    title: Option<&str>,
    url: Option<&str>,
    kind: &str,
    base_url: &str,
) -> bool {
    let Some(title) = title else {
        return false;
    };
    let suffix = format!(" ({kind})");
    if !title.trim().ends_with(&suffix) {
        return false;
    }
    let Some(url) = url else {
        return false;
    };
    url_belongs_to_connector(url, base_url)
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
    async fn jira_create_stores_browse_url_not_rest_self() {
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
                    base_url: "https://jira.example/".into(),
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
        assert_eq!(created.url, "https://jira.example/browse/SEC-9");
        assert!(!created.url.contains("/rest/"));
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "POST");
        assert!(calls[0].1.ends_with("/rest/api/2/issue"));
        assert!(calls[0].1.starts_with("https://jira.example/"));
    }

    #[tokio::test]
    async fn jira_update_uses_base_url_for_legacy_rest_id() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((204, json!({}))),
        });
        let client = IssueClient::with_http_and_secrets(
            http.clone(),
            Arc::new(|_| Some("secret-value".into())),
        );
        let updated = client
            .update_issue(
                Some("jira-token"),
                IssueUpdateRequest {
                    kind: "jira".into(),
                    base_url: "https://jira.example".into(),
                    project_key: Some("SEC".into()),
                    secret: String::new(),
                    summary: "Updated title".into(),
                    description: "Status: open".into(),
                    issue_id: "10001".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.key, "10001");
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "PUT");
        assert_eq!(calls[0].1, "https://jira.example/rest/api/2/issue/10001");
        let fields = &calls[0].2["fields"];
        assert_eq!(fields["summary"], "Updated title");
        assert!(fields.get("labels").is_none());
        assert!(fields.get("issuetype").is_none());
        assert!(fields.get("project").is_none());
    }

    #[tokio::test]
    async fn jira_update_with_key_targets_browse_compatible_id() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((204, json!({}))),
        });
        let client = IssueClient::with_http_and_secrets(
            http.clone(),
            Arc::new(|_| Some("secret-value".into())),
        );
        let updated = client
            .update_issue(
                Some("jira-token"),
                IssueUpdateRequest {
                    kind: "jira".into(),
                    base_url: "https://jira.example".into(),
                    project_key: Some("SEC".into()),
                    secret: String::new(),
                    summary: "Updated".into(),
                    description: "desc".into(),
                    issue_id: "SEC-9".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.key, "SEC-9");
        assert_eq!(updated.url, "https://jira.example/browse/SEC-9");
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls[0].1, "https://jira.example/rest/api/2/issue/SEC-9");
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
                    project_key: Some("g/p".into()),
                    secret: String::new(),
                    summary: "title".into(),
                    description: "body".into(),
                    labels: vec!["threat-forge".into()],
                },
            )
            .await
            .unwrap();
        assert_eq!(created.key, "#42");
        assert!(created.url.ends_with("/issues/42"));
    }

    #[tokio::test]
    async fn gitlab_update_puts_title_and_description_only() {
        let http = Arc::new(StubHttp {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((
                200,
                json!({"iid": 42, "id": 7, "web_url": "https://gitlab.example/g/p/-/issues/42"}),
            )),
        });
        let client = IssueClient::with_http_and_secrets(
            http.clone(),
            Arc::new(|_| Some("glpat-test".into())),
        );
        let updated = client
            .update_issue(
                Some("gl-token"),
                IssueUpdateRequest {
                    kind: "gitlab".into(),
                    base_url: "https://gitlab.example".into(),
                    project_key: Some("g/p".into()),
                    secret: String::new(),
                    summary: "new title".into(),
                    description: "Status: in_progress".into(),
                    issue_id: "#42".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.key, "#42");
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls[0].0, "PUT");
        assert_eq!(
            calls[0].1,
            "https://gitlab.example/api/v4/projects/g%2Fp/issues/42"
        );
        assert_eq!(calls[0].2["title"], "new title");
        assert!(calls[0].2.get("labels").is_none());
        assert!(calls[0].2.get("state_event").is_none());
    }

    #[test]
    fn resolves_legacy_jira_rest_and_browse_links() {
        assert_eq!(
            resolve_jira_issue_id(
                Some("https://jira.example/rest/api/2/issue/10001"),
                Some("SEC-9 (jira)")
            )
            .unwrap(),
            "10001"
        );
        assert_eq!(
            resolve_jira_issue_id(
                Some("https://jira.example/browse/SEC-9"),
                Some("SEC-9 (jira)")
            )
            .unwrap(),
            "SEC-9"
        );
        assert_eq!(
            resolve_gitlab_issue_iid(
                Some("https://gitlab.example/g/p/-/issues/42"),
                Some("#42 (gitlab)")
            )
            .unwrap(),
            "42"
        );
    }

    #[test]
    fn rejects_arbitrary_issue_identifiers() {
        assert!(validate_jira_issue_id("../etc/passwd").is_err());
        assert!(validate_jira_issue_id("https://evil.example/x").is_err());
        assert!(validate_gitlab_issue_iid("1;drop").is_err());
        assert!(!url_belongs_to_connector(
            "https://evil.example/browse/SEC-1",
            "https://jira.example"
        ));
    }
}
