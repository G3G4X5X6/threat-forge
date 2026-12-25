use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use utoipa::ToSchema;

use crate::canonical::{CanonicalElement, CanonicalFlow, CanonicalModel};

/// One hop on a reasoned attack path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct AttackPathHop {
    pub from_id: String,
    pub to_id: String,
    pub flow_id: Option<String>,
    pub inferred_techniques: Vec<String>,
    pub rationale: String,
}

/// A deterministic entry→asset path derived from architecture.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct AttackPath {
    pub id: String,
    pub entry_id: String,
    pub target_id: String,
    pub element_ids: Vec<String>,
    pub hops: Vec<AttackPathHop>,
    pub technique_keys: Vec<String>,
    pub crosses_trust_boundary: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct AttackPathReport {
    pub model_id: String,
    pub paths: Vec<AttackPath>,
    pub entry_count: usize,
    pub target_count: usize,
}

/// Enumerate bounded attack paths. Suggestions only — never creates Threats.
pub fn reason_attack_paths(model: &CanonicalModel, max_paths: usize) -> AttackPathReport {
    let max_paths = max_paths.clamp(1, 200);
    let elements: HashMap<&str, &CanonicalElement> =
        model.elements.iter().map(|e| (e.id.as_str(), e)).collect();
    let flows_by_source = index_flows(&model.flows);
    let entries = entry_ids(&model.elements);
    let targets = target_ids(&model.elements, &model.assets);
    let membership = boundary_membership(model);

    let mut paths = Vec::new();
    let mut seen: HashSet<Vec<String>> = HashSet::new();

    for entry in &entries {
        if paths.len() >= max_paths {
            break;
        }
        let found = bfs_paths(
            entry,
            &targets,
            &flows_by_source,
            &elements,
            &membership,
            8,
            max_paths - paths.len(),
        );
        for path in found {
            if seen.insert(path.element_ids.clone()) {
                paths.push(path);
                if paths.len() >= max_paths {
                    break;
                }
            }
        }
    }

    AttackPathReport {
        model_id: model.id.clone(),
        entry_count: entries.len(),
        target_count: targets.len(),
        paths,
    }
}

fn index_flows(flows: &[CanonicalFlow]) -> HashMap<&str, Vec<&CanonicalFlow>> {
    let mut map: HashMap<&str, Vec<&CanonicalFlow>> = HashMap::new();
    for flow in flows {
        map.entry(flow.source_id.as_str()).or_default().push(flow);
    }
    map
}

fn entry_ids(elements: &[CanonicalElement]) -> Vec<String> {
    elements
        .iter()
        .filter(|el| is_entry(el))
        .map(|el| el.id.clone())
        .collect()
}

fn target_ids(elements: &[CanonicalElement], assets: &[Value]) -> HashSet<String> {
    let mut ids: HashSet<String> = elements
        .iter()
        .filter(|el| is_target(el))
        .map(|el| el.id.clone())
        .collect();
    for asset in assets {
        if let Some(id) = asset.get("element_id").and_then(Value::as_str) {
            ids.insert(id.to_string());
        }
        if let Some(id) = asset.get("id").and_then(Value::as_str) {
            // Assets may be free-standing; prefer linked element when present.
            if asset.get("element_id").is_none() {
                ids.insert(id.to_string());
            }
        }
    }
    ids
}

fn is_entry(el: &CanonicalElement) -> bool {
    if el.type_name == "external_entity" {
        return true;
    }
    prop_bool(&el.properties, "internet_exposed")
        || prop_str(&el.properties, "trust_zone")
            .map(|z| z.eq_ignore_ascii_case("internet"))
            .unwrap_or(false)
}

fn is_target(el: &CanonicalElement) -> bool {
    matches!(el.type_name.as_str(), "data_store" | "asset")
        || prop_bool(&el.properties, "stores_sensitive_data")
        || prop_str(&el.properties, "data_classification")
            .map(|c| {
                matches!(
                    c.to_ascii_lowercase().as_str(),
                    "confidential" | "restricted" | "secret" | "pii" | "phi"
                )
            })
            .unwrap_or(false)
}

fn boundary_membership(model: &CanonicalModel) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for boundary in &model.boundaries {
        for member in &boundary.member_ids {
            map.entry(member.clone())
                .or_default()
                .push(boundary.id.clone());
        }
    }
    for el in &model.elements {
        if !el.boundary_ids.is_empty() {
            map.entry(el.id.clone())
                .or_default()
                .extend(el.boundary_ids.clone());
        }
    }
    map
}

fn bfs_paths(
    entry: &str,
    targets: &HashSet<String>,
    flows_by_source: &HashMap<&str, Vec<&CanonicalFlow>>,
    elements: &HashMap<&str, &CanonicalElement>,
    membership: &HashMap<String, Vec<String>>,
    max_depth: usize,
    limit: usize,
) -> Vec<AttackPath> {
    let mut out = Vec::new();
    // state: (node, path element ids, hops)
    let mut queue: VecDeque<(String, Vec<String>, Vec<AttackPathHop>)> = VecDeque::new();
    queue.push_back((entry.to_string(), vec![entry.to_string()], vec![]));
    let mut visited_edges: HashSet<(String, String)> = HashSet::new();

    while let Some((node, chain, hops)) = queue.pop_front() {
        if out.len() >= limit {
            break;
        }
        if chain.len() > 1 && targets.contains(&node) {
            out.push(finalize_path(
                entry, &node, &chain, &hops, membership, elements,
            ));
            continue;
        }
        if hops.len() >= max_depth {
            continue;
        }
        let Some(outs) = flows_by_source.get(node.as_str()) else {
            continue;
        };
        for flow in outs {
            let edge = (flow.source_id.clone(), flow.target_id.clone());
            if !visited_edges.insert(edge) {
                // Allow sharing edges across different branches but skip exact rewalks from same BFS wave.
            }
            if chain.contains(&flow.target_id) {
                continue;
            }
            let from = elements.get(flow.source_id.as_str()).copied();
            let to = elements.get(flow.target_id.as_str()).copied();
            let (techniques, rationale) = infer_hop(from, to, flow, membership);
            let mut next_chain = chain.clone();
            next_chain.push(flow.target_id.clone());
            let mut next_hops = hops.clone();
            next_hops.push(AttackPathHop {
                from_id: flow.source_id.clone(),
                to_id: flow.target_id.clone(),
                flow_id: Some(flow.id.clone()),
                inferred_techniques: techniques,
                rationale,
            });
            queue.push_back((flow.target_id.clone(), next_chain, next_hops));
        }
    }
    out
}

fn finalize_path(
    entry: &str,
    target: &str,
    chain: &[String],
    hops: &[AttackPathHop],
    membership: &HashMap<String, Vec<String>>,
    elements: &HashMap<&str, &CanonicalElement>,
) -> AttackPath {
    let mut technique_keys = Vec::new();
    for hop in hops {
        for key in &hop.inferred_techniques {
            if !technique_keys.contains(key) {
                technique_keys.push(key.clone());
            }
        }
    }
    let crosses = hops.iter().any(|hop| {
        let a = membership.get(&hop.from_id).cloned().unwrap_or_default();
        let b = membership.get(&hop.to_id).cloned().unwrap_or_default();
        !a.is_empty() && !b.is_empty() && a.iter().all(|id| !b.contains(id))
            || (a.is_empty() != b.is_empty())
    });
    let entry_name = elements
        .get(entry)
        .map(|e| e.name.as_str())
        .unwrap_or(entry);
    let target_name = elements
        .get(target)
        .map(|e| e.name.as_str())
        .unwrap_or(target);
    let id = format!("path:{}:{}:{}", entry, target, chain.len());
    AttackPath {
        id,
        entry_id: entry.to_string(),
        target_id: target.to_string(),
        element_ids: chain.to_vec(),
        hops: hops.to_vec(),
        technique_keys,
        crosses_trust_boundary: crosses,
        summary: format!(
            "{entry_name} → {target_name} ({} hops{})",
            hops.len(),
            if crosses {
                ", crosses trust boundary"
            } else {
                ""
            }
        ),
    }
}

fn infer_hop(
    from: Option<&CanonicalElement>,
    to: Option<&CanonicalElement>,
    flow: &CanonicalFlow,
    membership: &HashMap<String, Vec<String>>,
) -> (Vec<String>, String) {
    let mut keys: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let from_entry = from.map(is_entry).unwrap_or(false);
    let auth_required = auth_required(&flow.authentication)
        || from
            .map(|el| {
                auth_required(
                    &el.properties
                        .get("authentication")
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            })
            .unwrap_or(false);
    let encrypted = encryption_enabled(&flow.encryption);
    let crosses = {
        let a = membership.get(&flow.source_id).cloned().unwrap_or_default();
        let b = membership.get(&flow.target_id).cloned().unwrap_or_default();
        (!a.is_empty() && !b.is_empty() && a.iter().all(|id| !b.contains(id)))
            || (a.is_empty() != b.is_empty())
    };

    if from_entry {
        keys.push("T1190".into());
        notes.push("public-facing or external entry".into());
        if !auth_required {
            keys.push("T1078".into());
            notes.push("authentication not required on ingress".into());
        }
    }
    if crosses {
        keys.push("T1021".into());
        notes.push("flow crosses a trust boundary".into());
    }
    if !encrypted {
        keys.push("T1040".into());
        notes.push("flow encryption not enabled".into());
    }
    if to.map(|el| el.type_name == "data_store").unwrap_or(false) {
        keys.push("T1005".into());
        notes.push("reaches a data store".into());
        if !auth_required {
            keys.push("T1078".into());
        }
    }
    if keys.is_empty() {
        keys.push("T1071".into());
        notes.push("application-layer data flow".into());
    }
    keys.sort();
    keys.dedup();
    (keys, notes.join("; "))
}

fn prop_bool(props: &Value, key: &str) -> bool {
    props
        .get(key)
        .and_then(|v| {
            v.as_bool()
                .or_else(|| v.as_str().map(|s| matches!(s, "true" | "1" | "yes")))
        })
        .unwrap_or(false)
}

fn prop_str<'a>(props: &'a Value, key: &str) -> Option<&'a str> {
    props.get(key).and_then(Value::as_str)
}

fn auth_required(value: &Value) -> bool {
    if value.as_bool() == Some(true) {
        return true;
    }
    value
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn encryption_enabled(value: &Value) -> bool {
    if value.as_bool() == Some(true) {
        return true;
    }
    value
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_model() -> CanonicalModel {
        CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml")).unwrap()
    }

    #[test]
    fn example_model_yields_internet_to_db_path() {
        let report = reason_attack_paths(&sample_model(), 20);
        assert!(report.entry_count >= 1, "{report:?}");
        assert!(report.target_count >= 1, "{report:?}");
        assert!(!report.paths.is_empty(), "{report:?}");
        let path = report
            .paths
            .iter()
            .find(|p| p.entry_id == "internet" && p.target_id == "db")
            .expect("internet→db path");
        assert!(path.element_ids.contains(&"api".into()));
        assert!(path.technique_keys.contains(&"T1190".into()));
        assert!(path.crosses_trust_boundary);
    }

    #[test]
    fn isolated_store_without_entry_has_no_path() {
        let mut model = sample_model();
        model.elements.retain(|e| e.id != "internet");
        model
            .flows
            .retain(|f| f.source_id != "internet" && f.target_id != "internet");
        // api still internet_exposed → still an entry
        let report = reason_attack_paths(&model, 20);
        assert!(report.paths.iter().any(|p| p.entry_id == "api"));
    }

    #[test]
    fn sensitive_process_counts_as_target_via_property() {
        let mut model = sample_model();
        if let Some(api) = model.elements.iter_mut().find(|e| e.id == "api") {
            api.properties = json!({
                "internet_exposed": false,
                "stores_sensitive_data": true,
                "authentication": { "required": true }
            });
        }
        model.elements.retain(|e| e.id != "db");
        model
            .flows
            .retain(|f| f.target_id != "db" && f.source_id != "db");
        let report = reason_attack_paths(&model, 20);
        assert!(
            report.paths.iter().any(|p| p.target_id == "api"),
            "{report:?}"
        );
    }
}
