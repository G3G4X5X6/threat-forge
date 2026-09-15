//! Plugin runtime placeholder. v1 plugins are deny-by-default; WASM execution is deferred.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub capabilities: Vec<String>,
}

pub fn installed() -> Vec<PluginManifest> {
    vec![PluginManifest {
        id: "core.rules".into(),
        name: "Core rule runtime".into(),
        version: "1.0.0".into(),
        capabilities: vec![],
    }]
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
