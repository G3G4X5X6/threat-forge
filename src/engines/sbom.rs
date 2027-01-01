use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canonical::{CanonicalElement, CanonicalModel, CanonicalPoint, CanonicalSize};

const MAX_COMPONENTS: usize = 500;

/// Detect CycloneDX JSON (`bomFormat: CycloneDX`).
pub fn looks_like_cyclonedx(text: &str) -> bool {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("bomFormat")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("CycloneDX"))
        })
        .unwrap_or(false)
}

/// Detect SPDX JSON 2.2/2.3 (`spdxVersion` + `packages`).
pub fn looks_like_spdx_json(text: &str) -> bool {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    let version = v.get("spdxVersion").and_then(Value::as_str).unwrap_or("");
    version.starts_with("SPDX-2.")
        && v.get("packages")
            .and_then(Value::as_array)
            .is_some_and(|p| !p.is_empty())
}

pub fn try_parse_sbom(text: &str) -> Result<Option<(CanonicalModel, &'static str)>, String> {
    let trimmed = text.trim();
    if looks_like_cyclonedx(trimmed) {
        return Ok(Some((from_cyclonedx(trimmed)?, "cyclonedx")));
    }
    if looks_like_spdx_json(trimmed) {
        return Ok(Some((from_spdx(trimmed)?, "spdx")));
    }
    Ok(None)
}

fn from_cyclonedx(text: &str) -> Result<CanonicalModel, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("cyclonedx json: {e}"))?;
    let name = root
        .pointer("/metadata/component/name")
        .or_else(|| root.pointer("/metadata/component/bom-ref"))
        .and_then(Value::as_str)
        .unwrap_or("CycloneDX SBOM")
        .trim()
        .to_string();
    let components = root
        .get("components")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if components.is_empty() {
        // metadata.component alone still counts
        if root.pointer("/metadata/component").is_none() {
            return Err("CycloneDX document has no components".into());
        }
    }
    if components.len() > MAX_COMPONENTS {
        return Err(format!(
            "CycloneDX import is limited to {MAX_COMPONENTS} components"
        ));
    }

    let mut assets = Vec::new();
    let mut elements = Vec::new();
    let mut col = 0usize;
    let mut component_count = components.len();

    // Depth-first preorder keeps each nested component next to its parent assembly.
    let mut stack: Vec<(&Value, String, Option<&Value>)> = Vec::new();
    for (i, comp) in components.iter().enumerate().rev() {
        stack.push((comp, format!("c{i}"), None));
    }
    // Optional top-level application element from metadata.
    if let Some(meta) = root.pointer("/metadata/component") {
        stack.push((meta, "meta".into(), None));
    }

    while let Some((comp, key, parent)) = stack.pop() {
        let (mut asset, element) = component_to_records(comp, &key, col)?;
        if let Some(parent) = parent {
            asset["properties"]["parent_component_name"] = json!(parent
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim());
            if let Some(parent_ref) = parent
                .get("bom-ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                asset["properties"]["parent_bom_ref"] = json!(parent_ref);
            }
        }
        assets.push(asset);
        if let Some(el) = element {
            elements.push(el);
            col += 1;
        }

        if let Some(children) = comp.get("components") {
            let children = children
                .as_array()
                .ok_or_else(|| "CycloneDX nested components must be an array".to_string())?;
            component_count += children.len();
            if component_count > MAX_COMPONENTS {
                return Err(format!(
                    "CycloneDX import is limited to {MAX_COMPONENTS} components"
                ));
            }
            for (i, child) in children.iter().enumerate().rev() {
                stack.push((child, format!("{key}-nested-{i}"), Some(comp)));
            }
        }
    }

    Ok(draft_model(
        name,
        "Architecture and asset draft from a CycloneDX SBOM. Review before commit.",
        vec!["sbom".into(), "cyclonedx".into()],
        elements,
        assets,
    ))
}

fn from_spdx(text: &str) -> Result<CanonicalModel, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("spdx json: {e}"))?;
    let name = root
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("SPDX SBOM")
        .trim()
        .to_string();
    let packages = root
        .get("packages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if packages.is_empty() {
        return Err("SPDX document has no packages".into());
    }
    if packages.len() > MAX_COMPONENTS {
        return Err(format!(
            "SPDX import is limited to {MAX_COMPONENTS} packages"
        ));
    }

    let mut assets = Vec::new();
    let mut elements = Vec::new();
    let mut col = 0usize;
    for (i, pkg) in packages.iter().enumerate() {
        let pkg_name = pkg
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("package");
        let spdx_id = pkg
            .get("SPDXID")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let version = pkg
            .get("versionInfo")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let id = if spdx_id.is_empty() {
            format!("spdx-{}", short_hash(&format!("{pkg_name}:{version}:{i}")))
        } else {
            sanitize_id(spdx_id)
        };
        let element_id = format!("el-{id}");
        let asset_class = classify_spdx(pkg);
        // Create a backing store / process for application-like packages only.
        let make_element = matches!(asset_class.as_str(), "service" | "infrastructure");
        if make_element {
            elements.push(CanonicalElement {
                id: element_id.clone(),
                type_name: if asset_class == "infrastructure" {
                    "data_store".into()
                } else {
                    "process".into()
                },
                subtype: None,
                name: pkg_name.to_string(),
                description: Some(format!("From SPDX package {spdx_id}")),
                position: Some(CanonicalPoint {
                    x: 80.0 + (col as f64 % 4.0) * 180.0,
                    y: 80.0 + (col as f64 / 4.0).floor() * 120.0,
                }),
                size: Some(CanonicalSize {
                    width: 140.0,
                    height: 56.0,
                }),
                tags: vec!["sbom".into(), "spdx".into()],
                properties: json!({ "source": "spdx", "spdx_id": spdx_id }),
                boundary_ids: vec![],
            });
            col += 1;
        }
        let mut asset = json!({
            "id": id,
            "name": if version.is_empty() {
                pkg_name.to_string()
            } else {
                format!("{pkg_name}@{version}")
            },
            "description": pkg
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Imported from SPDX"),
            "classification": "internal",
            "asset_class": asset_class,
            "properties": {
                "source": "spdx",
                "spdx_id": spdx_id,
                "purl": pkg.get("externalRefs")
                    .and_then(Value::as_array)
                    .and_then(|refs| {
                        refs.iter().find_map(|r| {
                            if r.get("referenceType").and_then(Value::as_str) == Some("purl") {
                                r.get("referenceLocator").and_then(Value::as_str).map(str::to_string)
                            } else {
                                None
                            }
                        })
                    }),
            }
        });
        if make_element {
            asset
                .as_object_mut()
                .unwrap()
                .insert("element_ids".into(), json!([element_id]));
        }
        assets.push(asset);
    }

    Ok(draft_model(
        name,
        "Asset draft from an SPDX SBOM. Review before commit.",
        vec!["sbom".into(), "spdx".into()],
        elements,
        assets,
    ))
}

fn component_to_records(
    comp: &Value,
    fallback_key: &str,
    col: usize,
) -> Result<(Value, Option<CanonicalElement>), String> {
    let name = comp
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "CycloneDX component name is required".to_string())?;
    let version = comp
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let bom_ref = comp
        .get("bom-ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let id = if bom_ref.is_empty() {
        format!(
            "cdx-{}",
            short_hash(&format!("{name}:{version}:{fallback_key}"))
        )
    } else {
        sanitize_id(bom_ref)
    };
    let ctype = comp
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("library")
        .to_ascii_lowercase();
    let asset_class = classify_cyclonedx(&ctype);
    let make_element = matches!(
        ctype.as_str(),
        "application" | "container" | "firmware" | "device" | "operating-system"
    );
    let element_id = format!("el-{id}");
    let element = if make_element {
        Some(CanonicalElement {
            id: element_id.clone(),
            type_name: match ctype.as_str() {
                "container" | "device" | "operating-system" | "firmware" => "data_store".into(),
                _ => "process".into(),
            },
            subtype: Some(ctype.clone()),
            name: name.to_string(),
            description: Some(format!("From CycloneDX component ({ctype})")),
            position: Some(CanonicalPoint {
                x: 80.0 + (col as f64 % 4.0) * 180.0,
                y: 80.0 + (col as f64 / 4.0).floor() * 120.0,
            }),
            size: Some(CanonicalSize {
                width: 140.0,
                height: 56.0,
            }),
            tags: vec!["sbom".into(), "cyclonedx".into()],
            properties: json!({
                "source": "cyclonedx",
                "bom_ref": bom_ref,
                "component_type": ctype,
            }),
            boundary_ids: vec![],
        })
    } else {
        None
    };

    let mut asset = json!({
        "id": id,
        "name": if version.is_empty() {
            name.to_string()
        } else {
            format!("{name}@{version}")
        },
        "description": comp
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Imported from CycloneDX"),
        "classification": "internal",
        "asset_class": asset_class,
        "properties": {
            "source": "cyclonedx",
            "bom_ref": bom_ref,
            "component_type": ctype,
            "purl": comp.get("purl").and_then(Value::as_str),
        }
    });
    if element.is_some() {
        asset
            .as_object_mut()
            .unwrap()
            .insert("element_ids".into(), json!([element_id]));
    }
    Ok((asset, element))
}

fn classify_cyclonedx(ctype: &str) -> String {
    match ctype {
        "application" | "framework" => "service".into(),
        "container" | "device" | "firmware" | "operating-system" | "machine-learning-model" => {
            "infrastructure".into()
        }
        "cryptographic-asset" => "key".into(),
        "library" | "file" | "data" => "data".into(),
        _ => "third_party".into(),
    }
}

fn classify_spdx(pkg: &Value) -> String {
    let name = pkg
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let comment = pkg
        .get("comment")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let blob = format!("{name} {comment}");
    if blob.contains("container") || blob.contains("image") || blob.contains("os-") {
        "infrastructure".into()
    } else if blob.contains("app") || blob.contains("service") {
        "service".into()
    } else if blob.contains("key") || blob.contains("cert") {
        "key".into()
    } else {
        "third_party".into()
    }
}

fn draft_model(
    name: String,
    description: &str,
    tags: Vec<String>,
    elements: Vec<CanonicalElement>,
    assets: Vec<Value>,
) -> CanonicalModel {
    CanonicalModel {
        schema_version: "1.0".into(),
        id: "tm-sbom-draft".into(),
        name,
        description: Some(description.into()),
        project_id: None,
        project_name: None,
        environment: None,
        tags,
        elements,
        flows: vec![],
        boundaries: vec![],
        assets,
        data: vec![],
        threats: vec![],
        risks: vec![],
        candidates: vec![],
        controls: vec![],
        findings: vec![],
        remediations: vec![],
        security: None,
        analysis_policy: None,
        profile: None,
        architecture_locked: None,
        status: None,
        gate_policy: None,
        risk_model: None,
        risk_model_version: None,
        analysis: None,
    }
}

fn sanitize_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        format!("id-{}", short_hash(raw))
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn short_hash(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())[..12].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyclonedx_maps_components_to_assets() {
        let doc = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "metadata": {
            "component": { "type": "application", "name": "shop-api", "version": "1.2.0", "bom-ref": "app" }
          },
          "components": [
            { "type": "library", "name": "serde", "version": "1.0.0", "bom-ref": "pkg:cargo/serde@1.0.0", "purl": "pkg:cargo/serde@1.0.0" },
            { "type": "container", "name": "postgres", "version": "16", "bom-ref": "pkg:oci/postgres@16" }
          ]
        }"#;
        assert!(looks_like_cyclonedx(doc));
        let (model, format) = try_parse_sbom(doc).unwrap().unwrap();
        assert_eq!(format, "cyclonedx");
        assert_eq!(model.name, "shop-api");
        assert_eq!(model.assets.len(), 3);
        assert!(model.elements.len() >= 2); // application + container
        assert!(model.security.is_none());
        assert!(model.threats.is_empty());
    }

    #[test]
    fn cyclonedx_includes_nested_components() {
        let doc = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application", "name": "shop-api", "bom-ref": "app",
                    "components": [
                        { "type": "library", "name": "embedded", "bom-ref": "embedded" }
                    ]
                }
            },
            "components": [
                {
                    "type": "container", "name": "runtime", "bom-ref": "runtime",
                    "components": [
                        {
                            "type": "library", "name": "serde", "version": "1.0.0",
                            "bom-ref": "serde", "purl": "pkg:cargo/serde@1.0.0",
                            "components": [
                                { "type": "application", "name": "worker", "bom-ref": "worker" }
                            ]
                        }
                    ]
                },
                { "type": "library", "name": "flat", "bom-ref": "flat" }
            ]
        });
        let (model, format) = try_parse_sbom(&doc.to_string()).unwrap().unwrap();
        assert_eq!(format, "cyclonedx");
        let ids: Vec<&str> = model
            .assets
            .iter()
            .map(|asset| asset["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec!["app", "embedded", "runtime", "serde", "worker", "flat"]
        );
        assert_eq!(model.assets[1]["properties"]["parent_bom_ref"], "app");
        assert_eq!(model.assets[3]["properties"]["parent_bom_ref"], "runtime");
        assert_eq!(
            model.assets[3]["properties"]["purl"],
            "pkg:cargo/serde@1.0.0"
        );
        assert_eq!(model.assets[4]["properties"]["parent_bom_ref"], "serde");
        assert_eq!(
            model.assets[4]["properties"]["parent_component_name"],
            "serde"
        );
        assert_eq!(model.assets[4]["element_ids"], json!(["el-worker"]));
        assert!(model.elements.iter().any(|el| el.id == "el-worker"));
        assert!(model.threats.is_empty());
        assert!(model.candidates.is_empty());
        assert!(model.security.is_none());
    }

    #[test]
    fn cyclonedx_limits_and_validates_nested_components() {
        let children: Vec<Value> = (0..MAX_COMPONENTS)
            .map(|i| json!({ "type": "library", "name": format!("lib-{i}") }))
            .collect();
        let doc = json!({
            "bomFormat": "CycloneDX",
            "components": [
                { "type": "application", "name": "parent", "components": children }
            ]
        });
        let err = try_parse_sbom(&doc.to_string()).unwrap_err();
        assert!(err.contains("limited to 500"), "{err}");

        let malformed = json!({
            "bomFormat": "CycloneDX",
            "metadata": {
                "component": {
                    "type": "application", "name": "parent", "components": "invalid"
                }
            }
        });
        let err = try_parse_sbom(&malformed.to_string()).unwrap_err();
        assert!(err.contains("nested components must be an array"), "{err}");

        let unnamed = json!({
            "bomFormat": "CycloneDX",
            "components": [
                { "type": "application", "name": "parent", "components": [{ "type": "library" }] }
            ]
        });
        let err = try_parse_sbom(&unnamed.to_string()).unwrap_err();
        assert!(err.contains("component name is required"), "{err}");

        let metadata_only = json!({
            "bomFormat": "CycloneDX",
            "metadata": {
                "component": {
                    "type": "application", "name": "parent",
                    "components": [{ "type": "library", "name": "child" }]
                }
            }
        });
        let (model, _) = try_parse_sbom(&metadata_only.to_string()).unwrap().unwrap();
        assert_eq!(model.assets.len(), 2);
        assert_eq!(model.assets[1]["name"], "child");
    }

    #[test]
    fn spdx_maps_packages_to_assets() {
        let doc = r#"{
          "spdxVersion": "SPDX-2.3",
          "SPDXID": "SPDXRef-DOCUMENT",
          "name": "shop-sbom",
          "packages": [
            { "SPDXID": "SPDXRef-Package-app", "name": "shop-api", "versionInfo": "1.0.0", "comment": "service application" },
            { "SPDXID": "SPDXRef-Package-lib", "name": "lodash", "versionInfo": "4.17.21" }
          ]
        }"#;
        assert!(looks_like_spdx_json(doc));
        let (model, format) = try_parse_sbom(doc).unwrap().unwrap();
        assert_eq!(format, "spdx");
        assert_eq!(model.assets.len(), 2);
        assert!(model.threats.is_empty());
    }

    #[test]
    fn ignores_unrelated_json() {
        assert!(
            try_parse_sbom(r#"{"schema_version":"1.0","id":"x","name":"n"}"#)
                .unwrap()
                .is_none()
        );
    }
}
