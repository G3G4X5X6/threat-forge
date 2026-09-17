//! Plugin runtime: deny-by-default manifests. WASM execution is deferred.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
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

fn builtin() -> PluginManifest {
    PluginManifest {
        id: "core.rules".into(),
        name: "Core rule runtime".into(),
        version: "1.0.0".into(),
        capabilities: vec![],
        description: Some("Built-in deterministic rule engine".into()),
        entrypoint: None,
    }
}

fn sanitize_capabilities(caps: Vec<String>) -> Vec<String> {
    let denied: std::collections::HashSet<&str> =
        default_denied_capabilities().iter().copied().collect();
    caps.into_iter()
        .filter(|c| !denied.contains(c.as_str()))
        .collect()
}

fn load_manifest_file(path: &Path) -> AppResult<PluginManifest> {
    let text = std::fs::read_to_string(path).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut manifest: PluginManifest =
        serde_json::from_str(&text).map_err(|e| AppError::Validation(format!(
            "invalid plugin manifest {}: {e}",
            path.display()
        )))?;
    if manifest.id.trim().is_empty() || manifest.name.trim().is_empty() {
        return Err(AppError::Validation(format!(
            "plugin manifest {} requires id and name",
            path.display()
        )));
    }
    // v1: strip dangerous capabilities even if declared; WASM host not wired.
    manifest.capabilities = sanitize_capabilities(manifest.capabilities);
    Ok(manifest)
}

/// Built-in plus optional external manifests under `{plugins_dir}/*/manifest.json`.
pub fn installed(plugins_dir: &Path) -> Vec<PluginManifest> {
    let mut out = vec![builtin()];
    let Ok(entries) = std::fs::read_dir(plugins_dir) else {
        return out;
    };
    let mut external = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let manifest_path = if path.is_dir() {
            path.join("manifest.json")
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("manifest.json"))
        {
            path
        } else {
            continue;
        };
        if !manifest_path.is_file() {
            continue;
        }
        match load_manifest_file(&manifest_path) {
            Ok(m) => {
                if out.iter().any(|existing| existing.id == m.id) {
                    continue;
                }
                external.push(m);
            }
            Err(err) => {
                tracing::warn!(error = %err, path = %manifest_path.display(), "skipping plugin manifest");
            }
        }
    }
    external.sort_by(|a, b| a.id.cmp(&b.id));
    out.extend(external);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_external_manifest_and_strips_denied_caps() {
        let dir = tempdir().unwrap();
        let plugin = dir.path().join("sample-plugin");
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::write(
            plugin.join("manifest.json"),
            r#"{"id":"sample.export","name":"Sample Export","version":"0.1.0","capabilities":["network","model_read"]}"#,
        )
        .unwrap();
        let installed = installed(dir.path());
        assert!(installed.iter().any(|p| p.id == "core.rules"));
        let sample = installed.iter().find(|p| p.id == "sample.export").unwrap();
        assert_eq!(sample.capabilities, vec!["model_read".to_string()]);
        assert!(!sample.capabilities.iter().any(|c| c == "network"));
    }
}
