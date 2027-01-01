use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canonical::{
    CanonicalBoundary, CanonicalElement, CanonicalFlow, CanonicalModel, CanonicalPoint,
    CanonicalSize, ExportedCandidate, SecurityExport,
};

/// Detect an OWASP Threat Dragon (v1/v2) JSON document.
pub fn looks_like_threat_dragon(text: &str) -> bool {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    let has_summary_diagrams = v.get("summary").is_some()
        && v.get("detail")
            .and_then(|d| d.get("diagrams"))
            .and_then(Value::as_array)
            .is_some();
    let has_diagram_cells = v
        .pointer("/detail/diagrams/0/diagramJson/cells")
        .or_else(|| v.pointer("/detail/diagrams/0/cells"))
        .and_then(Value::as_array)
        .is_some();
    has_summary_diagrams || has_diagram_cells
}

/// Parse Threat Dragon JSON into a canonical architecture draft.
///
/// Threats already present in the TD file become **reviewable candidates**
/// (`generated_by=threat_dragon_import`, status `candidate`). They are never
/// accepted threats and never invent Evidence — only fields copied from the file.
pub fn try_parse_threat_dragon(
    text: &str,
) -> Result<Option<(CanonicalModel, &'static str)>, String> {
    let trimmed = text.trim();
    if !looks_like_threat_dragon(trimmed) {
        return Ok(None);
    }
    Ok(Some((from_threat_dragon(trimmed)?, "threat_dragon")))
}

fn from_threat_dragon(text: &str) -> Result<CanonicalModel, String> {
    let root: Value = serde_json::from_str(text).map_err(|e| format!("threat dragon json: {e}"))?;
    let title = root
        .pointer("/summary/title")
        .and_then(Value::as_str)
        .or_else(|| root.pointer("/summary/name").and_then(Value::as_str))
        .unwrap_or("Threat Dragon model")
        .trim()
        .to_string();
    let description = root
        .pointer("/summary/description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let diagrams = root
        .pointer("/detail/diagrams")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if diagrams.is_empty() {
        return Err("Threat Dragon document has no diagrams".into());
    }

    let mut elements = Vec::new();
    let mut flows = Vec::new();
    let mut boundaries = Vec::new();
    let mut candidates = Vec::new();
    let mut seen_element = std::collections::HashSet::new();
    let mut col = 0usize;

    for (di, diagram) in diagrams.iter().enumerate() {
        let cells = diagram
            .pointer("/diagramJson/cells")
            .or_else(|| diagram.get("cells"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for cell in cells {
            let cell_type = cell_type_name(&cell);
            let data = cell_data(&cell);
            let id = cell_id(&cell, di);
            let imported = match cell_type.as_str() {
                t if is_boundary(t) => {
                    let name = cell_name(&data, &cell, "Trust Boundary");
                    let (pos, size) = geometry(&cell, col);
                    boundaries.push(CanonicalBoundary {
                        id: id.clone(),
                        name,
                        parent_id: None,
                        position: Some(pos),
                        size: Some(size),
                        member_ids: vec![],
                        properties: json!({ "source": "threat_dragon" }),
                    });
                    true
                }
                t if is_flow(t) => {
                    let source = flow_endpoint(&cell, &data, "source");
                    let target = flow_endpoint(&cell, &data, "target");
                    if source.is_empty() || target.is_empty() {
                        continue;
                    }
                    let name = cell_name(&data, &cell, "Flow");
                    let protocol = data
                        .get("protocol")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let is_encrypted = data
                        .get("isEncrypted")
                        .or_else(|| data.get("encrypted"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let is_public = data
                        .get("isPublicNetwork")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    flows.push(CanonicalFlow {
                        id: id.clone(),
                        source_id: source,
                        target_id: target,
                        name: Some(name),
                        protocol,
                        authentication: json!({
                            "required": data
                                .get("isAuthenticated")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)
                        }),
                        encryption: json!({ "enabled": is_encrypted }),
                        data_ids: vec![],
                        properties: json!({
                            "source": "threat_dragon",
                            "isPublicNetwork": is_public,
                            "crosses_trust_boundary": data
                                .get("isCrossingTrustBoundary")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        }),
                    });
                    true
                }
                t if is_element(t) => {
                    if !seen_element.insert(id.clone()) {
                        continue;
                    }
                    let type_name = map_element_type(t);
                    let name = cell_name(&data, &cell, "Component");
                    let desc = data
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let (pos, size) = geometry(&cell, col);
                    col += 1;
                    let out_of_scope = data
                        .get("outOfScope")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let mut properties = json!({
                        "source": "threat_dragon",
                        "outOfScope": out_of_scope,
                        "internet_exposed": data
                            .get("providesAuthentication")
                            .and_then(Value::as_bool)
                            .map(|v| !v)
                            .unwrap_or(false),
                    });
                    if let Some(obj) = properties.as_object_mut() {
                        if data.get("isEncrypted").and_then(Value::as_bool) == Some(true) {
                            obj.insert(
                                "encryption".into(),
                                json!({ "at_rest": true, "enabled": true }),
                            );
                        }
                        if data.get("isLogging").and_then(Value::as_bool) == Some(true) {
                            obj.insert("audit_logging".into(), json!(true));
                        }
                        if let Some(priv_level) = data.get("privilegeLevel").and_then(Value::as_str)
                        {
                            if !priv_level.trim().is_empty() {
                                obj.insert("privileged".into(), json!(true));
                                obj.insert("privilegeLevel".into(), json!(priv_level));
                            }
                        }
                    }
                    elements.push(CanonicalElement {
                        id: id.clone(),
                        type_name,
                        subtype: None,
                        name,
                        description: desc,
                        position: Some(pos),
                        size: Some(size),
                        tags: vec!["threat_dragon".into()],
                        properties,
                        boundary_ids: vec![],
                    });
                    true
                }
                _ => false,
            };
            // Threat Dragon v1 stores threats on the cell; v2 stores them in data.
            // Every imported threat remains a candidate for human review.
            if imported {
                let mut cell_threats: Vec<&Value> = Vec::new();
                let nested = cell.pointer("/data/threats").and_then(Value::as_array);
                if let Some(threats) = nested {
                    cell_threats.extend(threats);
                }
                if let Some(threats) = cell.get("threats").and_then(Value::as_array) {
                    cell_threats.extend(
                        threats
                            .iter()
                            .filter(|threat| !nested.is_some_and(|n| n.contains(threat))),
                    );
                }
                for threat in cell_threats {
                    if let Some(cand) = candidate_from_td(threat, &id) {
                        candidates.push(cand);
                    }
                }
            }
        }
    }

    if elements.is_empty() && flows.is_empty() && boundaries.is_empty() {
        return Err("Threat Dragon document produced no architecture entities".into());
    }

    let security = if candidates.is_empty() {
        None
    } else {
        Some(SecurityExport {
            candidates: Some(candidates),
            ..SecurityExport::default()
        })
    };

    Ok(CanonicalModel {
        schema_version: "1.0".into(),
        id: "tm-threat-dragon-draft".into(),
        name: title,
        description: description.or_else(|| {
            Some("Architecture draft from OWASP Threat Dragon. Review before commit.".into())
        }),
        project_id: None,
        project_name: None,
        environment: None,
        tags: vec!["threat_dragon".into()],
        elements,
        flows,
        boundaries,
        assets: vec![],
        data: vec![],
        threats: vec![],
        risks: vec![],
        candidates: vec![],
        controls: vec![],
        findings: vec![],
        remediations: vec![],
        security,
        analysis_policy: None,
        profile: None,
        architecture_locked: None,
        status: None,
        gate_policy: None,
        risk_model: None,
        risk_model_version: None,
        analysis: None,
    })
}

fn candidate_from_td(threat: &Value, element_id: &str) -> Option<ExportedCandidate> {
    let title = threat
        .get("title")
        .or_else(|| threat.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let id = ["id", "threatId"]
        .iter()
        .find_map(|key| {
            threat
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("td-{}", short_hash(&format!("{element_id}:{title}"))));
    let description = threat
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mitigation = threat
        .get("mitigation")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let severity = normalize_severity(
        threat
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("medium"),
    );
    let stride = threat
        .get("type")
        .or_else(|| threat.get("stride"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let fingerprint = format!(
        "td:{}",
        short_hash(&format!("{element_id}|{title}|{description}"))
    );
    Some(ExportedCandidate {
        id,
        rule_id: "import.threat-dragon".into(),
        rule_version: "1.0.0".into(),
        rule_pack_version: Some("threat-dragon-import".into()),
        library_id: None,
        fingerprint,
        title,
        status: "candidate".into(),
        severity,
        confidence: 0.5,
        generated_by: "threat_dragon_import".into(),
        affected_element_ids: vec![element_id.to_string()],
        // Copied from the source file only — not invented Evidence records.
        evidence: json!({
            "source": "threat_dragon",
            "imported": true,
            "description": description,
            "stride_type": stride,
        }),
        recommendations: if mitigation.is_empty() {
            json!([])
        } else {
            json!([{ "note": mitigation, "source": "threat_dragon" }])
        },
        explanation: json!({
            "summary": "Imported from an OWASP Threat Dragon model for human review.",
            "source": "threat_dragon",
        }),
        taxonomy: vec![],
        assignee: None,
        suppression_reason: None,
        suppression_expires_at: None,
    })
}

/// Threat Dragon v1 stores properties directly on each diagram cell.
fn cell_data(cell: &Value) -> Value {
    let mut data = cell.get("data").cloned().unwrap_or(json!({}));
    if cell.get("data").is_none_or(Value::is_null) || data.is_object() {
        let legacy = [
            "description",
            "protocol",
            "isEncrypted",
            "encrypted",
            "isPublicNetwork",
            "isAuthenticated",
            "isCrossingTrustBoundary",
            "outOfScope",
            "providesAuthentication",
            "isLogging",
            "privilegeLevel",
        ];
        for key in legacy {
            if let Some(value) = cell.get(key) {
                if data.is_null() {
                    data = json!({});
                }
                if let Some(object) = data.as_object_mut() {
                    object.entry(key).or_insert_with(|| value.clone());
                }
            }
        }
    }
    data
}

fn flow_endpoint(cell: &Value, data: &Value, key: &str) -> String {
    let endpoint = cell.get(key);
    let nested = |field: &str| {
        endpoint
            .and_then(|value| value.get(field))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    nested("id")
        .or_else(|| nested("cell"))
        .or_else(|| endpoint.and_then(Value::as_str).filter(|v| !v.is_empty()))
        .or_else(|| data.get(key).and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn cell_type_name(cell: &Value) -> String {
    cell.get("type")
        .and_then(Value::as_str)
        .or_else(|| cell.pointer("/data/type").and_then(Value::as_str))
        .or_else(|| cell.get("shape").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn cell_id(cell: &Value, diagram_index: usize) -> String {
    cell.get("id")
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("td-cell-{diagram_index}-{}", short_hash(&cell.to_string())))
}

fn cell_name(data: &Value, cell: &Value, fallback: &str) -> String {
    data.get("name")
        .and_then(Value::as_str)
        .or_else(|| cell.pointer("/attrs/text/text").and_then(Value::as_str))
        .or_else(|| cell.pointer("/attrs/label/text").and_then(Value::as_str))
        .or_else(|| {
            cell.pointer("/labels/0/attrs/text/text")
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn geometry(cell: &Value, col: usize) -> (CanonicalPoint, CanonicalSize) {
    let x = cell
        .pointer("/position/x")
        .and_then(Value::as_f64)
        .unwrap_or(80.0 + (col as f64 % 4.0) * 180.0);
    let y = cell
        .pointer("/position/y")
        .and_then(Value::as_f64)
        .unwrap_or(80.0 + (col as f64 / 4.0).floor() * 140.0);
    let width = cell
        .pointer("/size/width")
        .and_then(Value::as_f64)
        .unwrap_or(120.0);
    let height = cell
        .pointer("/size/height")
        .and_then(Value::as_f64)
        .unwrap_or(60.0);
    (CanonicalPoint { x, y }, CanonicalSize { width, height })
}

fn is_boundary(t: &str) -> bool {
    let l = t.to_ascii_lowercase();
    l.contains("boundary") || l.ends_with(".tb")
}

fn is_flow(t: &str) -> bool {
    let l = t.to_ascii_lowercase();
    l.contains("flow") || l.contains("link") || l.ends_with(".flow")
}

fn is_element(t: &str) -> bool {
    let l = t.to_ascii_lowercase();
    l.contains("process")
        || l.contains("store")
        || l.contains("actor")
        || l.contains("entity")
        || l.contains("tm.process")
        || l.contains("tm.store")
        || l.contains("tm.actor")
}

fn map_element_type(t: &str) -> String {
    let l = t.to_ascii_lowercase();
    if l.contains("store") {
        "data_store".into()
    } else if l.contains("actor") || l.contains("entity") {
        "external_entity".into()
    } else {
        "process".into()
    }
}

fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical".into(),
        "high" => "high".into(),
        "low" => "low".into(),
        _ => "medium".into(),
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

    const MINI_TD: &str = r#"{
      "version": "2.2.0",
      "summary": { "title": "Demo Shop", "description": "TD sample" },
      "detail": {
        "diagrams": [{
          "id": 0,
          "title": "Main",
          "diagramType": "STRIDE",
          "diagramJson": {
            "cells": [
              {
                "type": "tm.Actor",
                "id": "actor-1",
                "position": { "x": 40, "y": 120 },
                "size": { "width": 100, "height": 60 },
                "data": { "type": "tm.Actor", "name": "Customer", "description": "Browser user" }
              },
              {
                "type": "tm.Process",
                "id": "proc-1",
                "position": { "x": 260, "y": 120 },
                "size": { "width": 120, "height": 60 },
                "data": {
                  "type": "tm.Process",
                  "name": "Web App",
                  "description": "Storefront",
                  "threats": [{
                    "id": "t-1",
                    "title": "Session fixation",
                    "severity": "High",
                    "type": "Spoofing",
                    "description": "Attacker fixes a session id",
                    "mitigation": "Rotate session on login",
                    "status": "Open"
                  }]
                }
              },
              {
                "type": "tm.Store",
                "id": "store-1",
                "position": { "x": 480, "y": 120 },
                "size": { "width": 120, "height": 60 },
                "data": { "type": "tm.Store", "name": "Orders DB", "isEncrypted": true }
              },
              {
                "type": "tm.Flow",
                "id": "flow-1",
                "source": { "id": "actor-1" },
                "target": { "id": "proc-1" },
                "data": { "type": "tm.Flow", "name": "HTTPS", "protocol": "HTTPS", "isEncrypted": true, "isAuthenticated": true }
              },
              {
                "type": "tm.Flow",
                "id": "flow-2",
                "source": { "id": "proc-1" },
                "target": { "id": "store-1" },
                "data": { "type": "tm.Flow", "name": "SQL", "protocol": "SQL", "isEncrypted": true }
              },
              {
                "type": "tm.Boundary",
                "id": "b-1",
                "position": { "x": 220, "y": 40 },
                "size": { "width": 420, "height": 220 },
                "data": { "type": "tm.Boundary", "name": "DMZ" }
              }
            ]
          }
        }]
      }
    }"#;

    #[test]
    fn detects_and_maps_architecture_and_candidates() {
        assert!(looks_like_threat_dragon(MINI_TD));
        let (model, format) = try_parse_threat_dragon(MINI_TD).unwrap().unwrap();
        assert_eq!(format, "threat_dragon");
        assert_eq!(model.name, "Demo Shop");
        assert_eq!(model.elements.len(), 3);
        assert_eq!(model.flows.len(), 2);
        assert_eq!(model.boundaries.len(), 1);
        let security = model.security.as_ref().unwrap();
        let cands = security.candidates.as_ref().unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].status, "candidate");
        assert_eq!(cands[0].generated_by, "threat_dragon_import");
        assert_eq!(cands[0].title, "Session fixation");
        // Must not place accepted threats on the draft.
        assert!(model.threats.is_empty());
        assert!(security.threats.is_empty());
    }

    fn threat_doc(title: &str) -> Value {
        json!({
            "title": title, "status": "Mitigated", "severity": "High",
            "type": "Information disclosure", "description": "Copied from source",
            "mitigation": "Use encryption"
        })
    }

    #[test]
    fn imports_native_v2_flows_and_threats_on_every_cell_kind() {
        let doc = json!({
            "version": "2.0.0",
            "summary": { "title": "Native v2" },
            "detail": { "diagrams": [{ "cells": [
                { "shape": "actor", "id": "a", "data": {
                    "type": "tm.Actor", "name": "Customer", "threats": [threat_doc("Actor threat")]
                }},
                { "shape": "process", "id": "p", "data": { "type": "tm.Process", "name": "API" } },
                {
                    "shape": "flow", "id": "f",
                    "source": { "cell": "a" }, "target": { "cell": "p" },
                    "data": {
                        "type": "tm.Flow", "name": "Request", "protocol": "HTTPS",
                        "isEncrypted": true, "threats": [threat_doc("Flow threat")]
                    }
                },
                {
                    "shape": "trust-boundary-box", "id": "b",
                    "data": { "type": "tm.Boundary", "name": "DMZ", "threats": [threat_doc("Boundary threat")] }
                },
                {
                    "shape": "trust-boundary-curve", "id": "curve",
                    "source": { "x": 10, "y": 10 }, "target": { "x": 20, "y": 20 },
                    "data": { "type": "tm.Boundary", "name": "Curve" }
                },
                {
                    "shape": "flow", "id": "incomplete",
                    "source": { "cell": "a" }, "data": { "type": "tm.Flow" }
                }
            ]}] }
        });
        let (model, _) = try_parse_threat_dragon(&doc.to_string()).unwrap().unwrap();
        assert_eq!(model.flows.len(), 1);
        assert_eq!(model.flows[0].source_id, "a");
        assert_eq!(model.flows[0].target_id, "p");
        assert_eq!(model.flows[0].encryption, json!({ "enabled": true }));
        assert_eq!(model.boundaries.len(), 2);
        let candidates = model
            .security
            .as_ref()
            .unwrap()
            .candidates
            .as_ref()
            .unwrap();
        let mut actual: Vec<_> = candidates
            .iter()
            .map(|c| {
                assert_eq!(c.status, "candidate");
                (c.title.as_str(), c.affected_element_ids[0].as_str())
            })
            .collect();
        actual.sort_unstable();
        assert_eq!(
            actual,
            vec![
                ("Actor threat", "a"),
                ("Boundary threat", "b"),
                ("Flow threat", "f")
            ]
        );
        assert!(model.threats.is_empty());
        assert!(!crate::engines::validation::has_errors(
            &crate::engines::validation::validate_model(&model)
        ));
    }

    #[test]
    fn imports_native_v1_cell_properties_and_avoids_duplicate_threats() {
        let doc = json!({
            "summary": { "title": "Native v1" },
            "detail": { "diagrams": [{ "diagramJson": { "cells": [
                { "type": "tm.Process", "id": "p", "privilegeLevel": "root",
                  "outOfScope": true, "threats": [threat_doc("Process threat")],
                  "attrs": { "text": { "text": "API" } } },
                { "type": "tm.Store", "id": "s", "isEncrypted": true },
                {
                    "type": "tm.Flow", "id": "f",
                    "source": { "id": "p" }, "target": { "id": "s" },
                    "protocol": "SQL", "isEncrypted": true, "isPublicNetwork": true,
                    "labels": [{ "attrs": { "text": { "text": "Query" } } }],
                    "threats": [threat_doc("Flow threat")],
                    "data": { "threats": [threat_doc("Flow threat")] }
                }
            ] } }] }
        });
        let (model, _) = try_parse_threat_dragon(&doc.to_string()).unwrap().unwrap();
        let process = model.elements.iter().find(|e| e.id == "p").unwrap();
        assert_eq!(process.properties["outOfScope"], true);
        assert_eq!(process.properties["privilegeLevel"], "root");
        let store = model.elements.iter().find(|e| e.id == "s").unwrap();
        assert_eq!(store.properties["encryption"]["enabled"], true);
        assert_eq!(model.flows[0].name.as_deref(), Some("Query"));
        assert_eq!(model.flows[0].protocol.as_deref(), Some("SQL"));
        assert_eq!(model.flows[0].encryption["enabled"], true);
        assert_eq!(model.flows[0].properties["isPublicNetwork"], true);
        let candidates = model
            .security
            .as_ref()
            .unwrap()
            .candidates
            .as_ref()
            .unwrap();
        assert_eq!(candidates.len(), 2);
        assert!(candidates.iter().all(|c| c.status == "candidate"));
        assert!(model.threats.is_empty());
    }

    #[test]
    fn ignores_plain_canonical_json() {
        let canonical = r#"{"schema_version":"1.0","id":"x","name":"n","elements":[],"flows":[]}"#;
        assert!(!looks_like_threat_dragon(canonical));
        assert!(try_parse_threat_dragon(canonical).unwrap().is_none());
    }
}
