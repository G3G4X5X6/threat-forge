//! Plugin runtime placeholder. v1 plugins are deny-by-default; WASM execution is deferred.

#[derive(Debug, Clone)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub capabilities: Vec<String>,
}

pub fn default_denied_capabilities() -> &'static [&'static str] {
    &[
        "model_write",
        "evidence_write",
        "finding_write",
        "filesystem",
        "network",
        "process",
        "database",
    ]
}
