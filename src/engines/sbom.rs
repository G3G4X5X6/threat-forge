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
                "component_uid": id,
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
            // Stable when bom-ref is omitted so reimport can dedupe after id remapping.
            "component_uid": id,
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

/// True when `source_format` is a CycloneDX or SPDX SBOM draft.
pub fn is_sbom_format(format: &str) -> bool {
    matches!(format, "cyclonedx" | "spdx")
}

/// Stable component identity for SBOM inventory merge.
///
/// Preference order: non-empty `bom_ref` / `spdx_id`, then `purl`, then `component_uid`
/// (the parse-time generated id stored even when the SBOM omitted bom-ref/SPDXID). Matching
/// uses these keys rather than row ids so a remapped database id still deduplicates on
/// reimport. Records without an SBOM `source` are not treated as SBOM components.
pub fn sbom_component_key(asset: &Value) -> Option<String> {
    let properties = asset.get("properties").filter(|v| v.is_object())?;
    let source = properties
        .get("source")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| matches!(*s, "cyclonedx" | "spdx"))?;
    let non_empty = |value: Option<&Value>| -> Option<String> {
        value
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(component_id) =
        non_empty(properties.get("bom_ref")).or_else(|| non_empty(properties.get("spdx_id")))
    {
        return Some(format!("{source}:{component_id}"));
    }
    if let Some(purl) = non_empty(properties.get("purl")) {
        return Some(format!("{source}:purl:{purl}"));
    }
    let uid = non_empty(properties.get("component_uid")).or_else(|| non_empty(asset.get("id")))?;
    Some(format!("{source}:uid:{uid}"))
}

/// Match SBOM components consistently for import preview and commit.
/// Indices refer to the existing inventory, followed by components appended during the import.
pub struct SbomMatcher {
    index: std::collections::HashMap<String, usize>,
    legacy: Vec<(usize, Value)>,
}

fn sbom_property<'a>(asset: &'a Value, key: &str) -> Option<&'a str> {
    asset
        .get("properties")?
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn anonymous_source(asset: &Value) -> Option<&str> {
    let source = sbom_property(asset, "source").filter(|source| is_sbom_format(source))?;
    if ["bom_ref", "spdx_id", "purl"]
        .iter()
        .any(|key| sbom_property(asset, key).is_some())
    {
        return None;
    }
    Some(source)
}

fn asset_name(asset: &Value) -> Option<&str> {
    asset
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

impl SbomMatcher {
    pub fn new(existing: &[Value]) -> Self {
        let mut index = std::collections::HashMap::new();
        let mut legacy = Vec::new();
        for (i, asset) in existing.iter().enumerate() {
            if let Some(key) = sbom_component_key(asset) {
                index.insert(key, i);
            }
            if anonymous_source(asset).is_some() && sbom_property(asset, "component_uid").is_none()
            {
                legacy.push((i, asset.clone()));
            }
        }
        Self { index, legacy }
    }

    /// Find an exact identity first. Pre-2.1.5 components whose database ids were remapped
    /// can fall back to the same source, name and version only when that match is unique.
    pub fn find(&self, incoming: &Value, key: &str, all_incoming: &[Value]) -> Option<usize> {
        if let Some(&index) = self.index.get(key) {
            return Some(index);
        }
        let source = anonymous_source(incoming)?;
        let name = asset_name(incoming)?;
        let compatible = |asset: &Value| {
            anonymous_source(asset) == Some(source)
                && asset_name(asset) == Some(name)
                && match (
                    sbom_property(asset, "component_type"),
                    sbom_property(incoming, "component_type"),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                }
        };
        if self.legacy.is_empty() {
            return None;
        }
        let incoming_keys: std::collections::HashSet<String> =
            all_incoming.iter().filter_map(sbom_component_key).collect();
        let mut candidates = self.legacy.iter().filter(|(_, asset)| {
            compatible(asset)
                && !sbom_component_key(asset)
                    .is_some_and(|existing_key| incoming_keys.contains(&existing_key))
        });
        let (index, _) = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        if all_incoming
            .iter()
            .filter(|asset| compatible(asset))
            .count()
            != 1
        {
            return None;
        }
        Some(*index)
    }

    pub fn record(&mut self, key: String, index: usize) {
        self.index.insert(key, index);
        self.legacy.retain(|(i, _)| *i != index);
    }
}

/// Whether the model already has architecture or inventory that an SBOM commit must keep.
pub fn model_has_existing_structure(model: &CanonicalModel) -> bool {
    !model.elements.is_empty()
        || !model.flows.is_empty()
        || !model.boundaries.is_empty()
        || !model.assets.is_empty()
        || !model.data.is_empty()
        || model.security.is_some()
}

/// Build the canonical model that committing an SBOM draft would produce.
///
/// Empty models receive the full SBOM draft (assets, light architecture, name/tags)
/// as before. Populated models keep architecture, data flows, trust boundaries, data
/// objects, security records, and identity; SBOM components are merged into assets by
/// [`sbom_component_key`]. Matched components keep user classification, CIA levels, and
/// element links. Components present in the model but absent from the newer SBOM are
/// retained (additive import; SBOM is not a full inventory authority).
pub fn merge_sbom_draft(current: &CanonicalModel, sbom: &CanonicalModel) -> CanonicalModel {
    if !model_has_existing_structure(current) {
        return sbom.clone();
    }

    let mut merged = current.clone();
    let mut matcher = SbomMatcher::new(&merged.assets);

    for incoming in &sbom.assets {
        let Some(key) = sbom_component_key(incoming) else {
            // Unkeyed draft rows are appended; commit still collision-guards ids.
            merged.assets.push(incoming.clone());
            continue;
        };
        if let Some(idx) = matcher.find(incoming, &key, &sbom.assets) {
            merged.assets[idx] = merge_matched_sbom_asset(&merged.assets[idx], incoming);
            matcher.record(key, idx);
        } else {
            matcher.record(key, merged.assets.len());
            merged.assets.push(incoming.clone());
        }
    }

    // Architecture, flows, boundaries, data, security, and identity stay on `current`.
    merged
}

fn merge_matched_sbom_asset(existing: &Value, incoming: &Value) -> Value {
    let mut out = existing.clone();
    let obj = out.as_object_mut().expect("asset value is object");

    if let Some(name) = incoming.get("name").and_then(Value::as_str) {
        obj.insert("name".into(), json!(name));
    }
    if let Some(description) = incoming.get("description") {
        obj.insert("description".into(), description.clone());
    }
    // Preserve user asset class, classification and CIA when set; fill only when unset.
    for field in [
        "asset_class",
        "classification",
        "confidentiality",
        "integrity",
        "availability",
    ] {
        let existing_set = obj
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some();
        if !existing_set {
            if let Some(value) = incoming.get(field) {
                obj.insert(field.into(), value.clone());
            }
        }
    }

    let mut properties = obj
        .get("properties")
        .cloned()
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}));
    let element_ids = properties.get("element_ids").cloned();
    if let Some(incoming_props) = incoming.get("properties").filter(|v| v.is_object()) {
        if let Some(map) = properties.as_object_mut() {
            if let Some(incoming_map) = incoming_props.as_object() {
                for (k, v) in incoming_map {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
    }
    if let Some(ids) = incoming.get("element_ids") {
        // Top-level element_ids on the draft mirror properties; prefer existing links.
        let _ = ids;
    }
    if let Some(ids) = element_ids {
        if let Some(map) = properties.as_object_mut() {
            map.insert("element_ids".into(), ids);
        }
    } else if let Some(ids) = existing.get("element_ids") {
        if let Some(map) = properties.as_object_mut() {
            map.insert("element_ids".into(), ids.clone());
        }
        obj.insert("element_ids".into(), ids.clone());
    }
    // Keep top-level element_ids in sync with preserved properties.
    if let Some(ids) = properties.get("element_ids") {
        obj.insert("element_ids".into(), ids.clone());
    }
    obj.insert("properties".into(), properties);
    // Never change the stored id of a matched row.
    if let Some(id) = existing.get("id") {
        obj.insert("id".into(), id.clone());
    }
    out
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
    fn legacy_sbom_fallback_requires_unique_compatible_component() {
        let doc = json!({
            "bomFormat": "CycloneDX",
            "components": [{"type": "library", "name": "legacy", "version": "1.0"}]
        });
        let (incoming, _) = try_parse_sbom(&doc.to_string()).unwrap().unwrap();
        let mut legacy = incoming.assets[0].clone();
        legacy["id"] = json!("legacy-remapped");
        legacy["asset_class"] = json!("credential");
        legacy["properties"]
            .as_object_mut()
            .unwrap()
            .remove("component_uid");

        let mut current = incoming.clone();
        current.assets = vec![legacy.clone()];
        let merged = merge_sbom_draft(&current, &incoming);
        assert_eq!(merged.assets.len(), 1);
        assert_eq!(merged.assets[0]["id"], "legacy-remapped");
        assert_eq!(merged.assets[0]["asset_class"], "credential");
        assert_eq!(
            merged.assets[0]["properties"]["component_uid"],
            incoming.assets[0]["properties"]["component_uid"]
        );

        let mut second = legacy.clone();
        second["id"] = json!("another-legacy");
        current.assets.push(second);
        assert_eq!(merge_sbom_draft(&current, &incoming).assets.len(), 3);

        current.assets = vec![legacy.clone()];
        let mut duplicate_incoming = incoming.clone();
        duplicate_incoming.assets[0]["id"] = json!("other-incoming");
        let mut other = duplicate_incoming.assets[0].clone();
        other["properties"]["component_uid"] = json!("cdx-other");
        duplicate_incoming.assets.push(other);
        // Incoming components with distinct generated identities and the same name
        // are ambiguous, so neither claims the legacy asset.
        assert_eq!(
            merge_sbom_draft(&current, &duplicate_incoming).assets.len(),
            3
        );

        for (field, value) in [("source", "spdx"), ("bom_ref", "different-component")] {
            let mut unrelated = legacy.clone();
            unrelated["properties"][field] = json!(value);
            current.assets = vec![unrelated];
            assert_eq!(merge_sbom_draft(&current, &incoming).assets.len(), 2);
        }
        let mut manual = legacy.clone();
        manual["properties"] = json!({});
        current.assets = vec![manual];
        assert_eq!(merge_sbom_draft(&current, &incoming).assets.len(), 2);

        let mut different_version = legacy;
        different_version["name"] = json!("legacy@2.0");
        current.assets = vec![different_version];
        assert_eq!(merge_sbom_draft(&current, &incoming).assets.len(), 2);
    }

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

    #[test]
    fn merge_into_populated_model_preserves_architecture_and_user_fields() {
        let doc = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "components": [
            { "type": "library", "name": "serde", "version": "1.0.0", "bom-ref": "pkg:cargo/serde@1.0.0" },
            { "type": "library", "name": "newlib", "version": "2.0.0", "bom-ref": "pkg:cargo/newlib@2.0.0" }
          ]
        }"#;
        let (sbom, format) = try_parse_sbom(doc).unwrap().unwrap();
        assert_eq!(format, "cyclonedx");

        let mut current = sbom.clone();
        current.name = "Existing model".into();
        current.description = Some("keep me".into());
        current.environment = Some("production".into());
        current.tags = vec!["prod".into()];
        current.elements = vec![CanonicalElement {
            id: "user-api".into(),
            type_name: "process".into(),
            subtype: None,
            name: "User API".into(),
            description: None,
            position: Some(CanonicalPoint { x: 10.0, y: 20.0 }),
            size: None,
            tags: vec![],
            properties: json!({}),
            boundary_ids: vec![],
        }];
        current.flows = vec![];
        current.boundaries = vec![];
        // Keep only the serde asset, with user edits and a remapped id.
        let mut asset = current
            .assets
            .iter()
            .find(|a| a["properties"]["bom_ref"] == "pkg:cargo/serde@1.0.0")
            .unwrap()
            .clone();
        asset["id"] = json!("remapped-serde");
        asset["classification"] = json!("restricted");
        asset["confidentiality"] = json!("high");
        asset["integrity"] = json!("high");
        asset["availability"] = json!("medium");
        asset["element_ids"] = json!(["user-api"]);
        asset["properties"]["element_ids"] = json!(["user-api"]);
        current.assets = vec![
            asset,
            json!({"id":"manual","name":"Manual asset","properties":{}}),
        ];
        current.data = vec![json!({"id":"d1","name":"PII"})];

        let merged = merge_sbom_draft(&current, &sbom);
        assert_eq!(merged.name, "Existing model");
        assert_eq!(merged.description.as_deref(), Some("keep me"));
        assert_eq!(merged.environment.as_deref(), Some("production"));
        assert_eq!(merged.tags, vec!["prod".to_string()]);
        assert_eq!(merged.elements.len(), 1);
        assert_eq!(merged.elements[0].id, "user-api");
        assert_eq!(merged.elements[0].position.as_ref().unwrap().x, 10.0);
        assert_eq!(merged.data.len(), 1);
        assert_eq!(merged.assets.len(), 3, "{:?}", merged.assets);
        let serde_asset = merged
            .assets
            .iter()
            .find(|a| a["id"] == "remapped-serde")
            .unwrap();
        assert_eq!(serde_asset["classification"], "restricted");
        assert_eq!(serde_asset["confidentiality"], "high");
        assert_eq!(serde_asset["element_ids"], json!(["user-api"]));
        assert!(
            merged
                .assets
                .iter()
                .any(|a| a["name"].as_str().unwrap_or("").starts_with("newlib")),
            "{:?}",
            merged.assets
        );
        assert!(merged.assets.iter().any(|a| a["id"] == "manual"));
    }

    #[test]
    fn sbom_component_key_falls_back_when_bom_ref_empty() {
        let with_uid = json!({
            "id": "cdx-abc",
            "name": "lib@1",
            "properties": {
                "source": "cyclonedx",
                "bom_ref": "",
                "component_uid": "cdx-abc",
                "purl": null
            }
        });
        assert_eq!(
            sbom_component_key(&with_uid).as_deref(),
            Some("cyclonedx:uid:cdx-abc")
        );
        let with_purl = json!({
            "id": "x",
            "properties": {
                "source": "cyclonedx",
                "bom_ref": "",
                "purl": "pkg:cargo/foo@1.0.0"
            }
        });
        assert_eq!(
            sbom_component_key(&with_purl).as_deref(),
            Some("cyclonedx:purl:pkg:cargo/foo@1.0.0")
        );
    }

    #[test]
    fn reimport_without_bom_ref_does_not_duplicate() {
        let doc = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "components": [
            { "type": "library", "name": "lonely", "version": "9.9.9" }
          ]
        }"#;
        let (sbom, _) = try_parse_sbom(doc).unwrap().unwrap();
        assert_eq!(sbom.assets.len(), 1);
        let props = &sbom.assets[0]["properties"];
        assert_eq!(props["bom_ref"], "");
        assert!(props["component_uid"].as_str().unwrap().starts_with("cdx-"));
        assert!(sbom_component_key(&sbom.assets[0]).is_some());

        let mut current = sbom.clone();
        current.name = "Existing".into();
        current.elements = vec![CanonicalElement {
            id: "keep".into(),
            type_name: "process".into(),
            subtype: None,
            name: "Keep".into(),
            description: None,
            position: None,
            size: None,
            tags: vec![],
            properties: json!({}),
            boundary_ids: vec![],
        }];
        // Simulate DB id remapping while preserving component_uid.
        current.assets[0]["id"] = json!("remapped-row");
        let once = merge_sbom_draft(&current, &sbom);
        let twice = merge_sbom_draft(&once, &sbom);
        assert_eq!(once.assets.len(), 1, "{:?}", once.assets);
        assert_eq!(twice.assets.len(), 1, "{:?}", twice.assets);
        assert_eq!(twice.assets[0]["id"], "remapped-row");
    }

    #[test]
    fn security_only_model_is_treated_as_populated() {
        let model = CanonicalModel {
            schema_version: "1.0".into(),
            id: "tm".into(),
            name: "Named".into(),
            description: None,
            project_id: None,
            project_name: None,
            environment: None,
            tags: vec![],
            elements: vec![],
            flows: vec![],
            boundaries: vec![],
            assets: vec![],
            data: vec![],
            threats: vec![],
            risks: vec![],
            candidates: vec![],
            controls: vec![],
            findings: vec![],
            remediations: vec![],
            security: Some(Default::default()),
            analysis_policy: None,
            profile: None,
            architecture_locked: None,
            status: None,
            gate_policy: None,
            risk_model: None,
            risk_model_version: None,
            analysis: None,
        };
        assert!(model_has_existing_structure(&model));
        let doc = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "components": [ { "type": "library", "name": "x", "bom-ref": "x" } ]
        }"#;
        let (sbom, _) = try_parse_sbom(doc).unwrap().unwrap();
        let merged = merge_sbom_draft(&model, &sbom);
        assert_eq!(merged.name, "Named");
        assert!(merged.security.is_some());
        assert!(merged.elements.is_empty());
        assert_eq!(merged.assets.len(), 1);
    }

    #[test]
    fn merge_into_empty_model_keeps_full_sbom_draft() {
        let doc = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "metadata": { "component": { "type": "application", "name": "shop-api", "bom-ref": "app" } },
          "components": [
            { "type": "library", "name": "serde", "bom-ref": "pkg:cargo/serde@1.0.0" }
          ]
        }"#;
        let (sbom, _) = try_parse_sbom(doc).unwrap().unwrap();
        let empty = CanonicalModel {
            schema_version: "1.0".into(),
            id: "tm-empty".into(),
            name: "Blank".into(),
            description: None,
            project_id: None,
            project_name: None,
            environment: None,
            tags: vec![],
            elements: vec![],
            flows: vec![],
            boundaries: vec![],
            assets: vec![],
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
        };
        let merged = merge_sbom_draft(&empty, &sbom);
        assert_eq!(merged.name, sbom.name);
        assert_eq!(merged.assets.len(), sbom.assets.len());
        assert_eq!(merged.elements.len(), sbom.elements.len());
        assert!(!merged.elements.is_empty());
    }
}
