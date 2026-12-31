use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};

use crate::canonical::CanonicalModel;
use crate::domain::CandidateHit;
use crate::engines::expr::eval_bool;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleDef {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub scope: RuleScope,
    #[serde(default)]
    pub r#match: RuleMatch,
    #[serde(default)]
    pub conditions: RuleConditions,
    pub threat: RuleThreat,
    #[serde(default)]
    pub evidence: RuleEvidence,
    #[serde(default)]
    pub recommendations: Vec<RuleRecommendation>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleScope {
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default = "default_traversal_depth")]
    pub max_depth: u8,
}

impl Default for RuleScope {
    fn default() -> Self {
        Self {
            primary: None,
            max_depth: default_traversal_depth(),
        }
    }
}

fn default_traversal_depth() -> u8 {
    3
}

fn traversal_depth(rule: &RuleDef) -> u8 {
    rule.scope.max_depth.clamp(1, 3)
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RuleMatch {
    #[serde(default)]
    pub element_type: Option<String>,
    #[serde(default)]
    pub element_types: Vec<String>,
    #[serde(default)]
    pub flow: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RuleConditions {
    #[serde(default)]
    pub all: Vec<RuleCondition>,
    #[serde(default)]
    pub any: Vec<RuleCondition>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleCondition {
    pub expr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleThreat {
    #[serde(default)]
    pub library_id: Option<String>,
    pub severity: String,
    #[serde(default)]
    pub stride: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub taxonomy: Vec<crate::domain::TaxonomyMapping>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RuleEvidence {
    #[serde(default)]
    pub template: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleRecommendation {
    Control { control_id: String },
    Text(String),
}

impl RuleRecommendation {
    pub fn as_text(&self) -> String {
        match self {
            Self::Control { control_id } => format!("Apply control `{control_id}`"),
            Self::Text(text) => text.clone(),
        }
    }

    pub fn control_id(&self) -> Option<&str> {
        match self {
            Self::Control { control_id } => Some(control_id),
            Self::Text(_) => None,
        }
    }
}

pub fn parse_rule(yaml: &str) -> Result<RuleDef, serde_yaml::Error> {
    serde_yaml::from_str(yaml)
}

pub fn builtin_rules() -> Vec<RuleDef> {
    const FILES: &[&str] = &[
        include_str!("../../rules/example-api-missing-authentication.yaml"),
        include_str!("../../rules/core.unencrypted-data-flow.yaml"),
        include_str!("../../rules/core.disclosure-unencrypted-classified-flow.yaml"),
        include_str!("../../rules/stride.spoofing-unauthenticated-entry.yaml"),
        include_str!("../../rules/stride.spoofing-unauthenticated-mesh.yaml"),
        include_str!("../../rules/stride.repudiation-missing-audit.yaml"),
        include_str!("../../rules/stride.dos-missing-rate-limit.yaml"),
        include_str!("../../rules/stride.dos-high-availability-unrated.yaml"),
        include_str!("../../rules/core.trust-boundary-crossing-unencrypted.yaml"),
        include_str!("../../rules/web.missing-csrf-protection.yaml"),
        include_str!("../../rules/web.insecure-cookies.yaml"),
        include_str!("../../rules/api.missing-authorization.yaml"),
        include_str!("../../rules/api.object-authorization-missing.yaml"),
        include_str!("../../rules/api.function-authorization-missing.yaml"),
        include_str!("../../rules/api.cross-tenant-access.yaml"),
        include_str!("../../rules/identity.credential-in-transit-unprotected.yaml"),
        include_str!("../../rules/identity.privilege-escalation-unverified-authorization.yaml"),
        include_str!("../../rules/identity.missing-mfa.yaml"),
        include_str!("../../rules/identity.credential-reachability.yaml"),
        include_str!("../../rules/microservice.missing-mtls.yaml"),
        include_str!("../../rules/stride.tampering-mass-assignment.yaml"),
        include_str!("../../rules/stride.tampering-unauthenticated-integrity.yaml"),
        include_str!("../../rules/stride.disclosure-public-data-store.yaml"),
        include_str!("../../rules/stride.disclosure-restricted-data.yaml"),
        include_str!("../../rules/stride.disclosure-reachable-restricted-data.yaml"),
        include_str!("../../rules/stride.elevation-privileged-workload.yaml"),
        include_str!("../../rules/cloud.unencrypted-data-store.yaml"),
        include_str!("../../rules/cloud.unrestricted-egress.yaml"),
        include_str!("../../rules/cloud.exposed-queue.yaml"),
        include_str!("../../rules/cloud.component-outside-zone.yaml"),
        include_str!("../../rules/container.host-network.yaml"),
        include_str!("../../rules/container.root-user.yaml"),
        include_str!("../../rules/container.writable-root-filesystem.yaml"),
        include_str!("../../rules/api.excessive-data-exposure.yaml"),
        include_str!("../../rules/api.unrestricted-resource-consumption.yaml"),
        include_str!("../../rules/api.ssrf-user-url-fetch.yaml"),
        include_str!("../../rules/api.missing-input-validation.yaml"),
        include_str!("../../rules/api.unsafe-third-party-consumption.yaml"),
        include_str!("../../rules/web.debug-errors-exposed.yaml"),
        include_str!("../../rules/web.permissive-cors.yaml"),
        include_str!("../../rules/web.unauthenticated-admin-interface.yaml"),
        include_str!("../../rules/api.deprecated-version-exposed.yaml"),
        include_str!("../../rules/cloud.missing-network-policy.yaml"),
        include_str!("../../rules/container.mutable-image-tag.yaml"),
    ];
    FILES
        .iter()
        .map(|yaml| parse_rule(yaml).expect("built-in rule must parse"))
        .collect()
}

/// Pack name for a rule. Mesh spoofing is scoped to the microservice pack even though its id starts with `stride.`.
pub fn pack_of(rule: &RuleDef) -> &str {
    if rule.tags.iter().any(|t| t == "microservice") || rule.id.contains("unauthenticated-mesh") {
        return "microservice";
    }
    rule.id.split('.').next().unwrap_or("core")
}

pub fn packs_for_profile(profile: Option<&str>) -> Option<&'static [&'static str]> {
    // Every kit models data, so the identity rules (credentials, keys, privileges) load with
    // every profile rather than being tied to one.
    match profile {
        None => None,
        Some("sdl") => Some(&["core", "stride", "identity", "attack"]),
        Some("web-api") => Some(&["core", "stride", "web", "api", "identity", "attack"]),
        Some("cloud") => Some(&["core", "stride", "cloud", "container", "identity", "attack"]),
        Some("microservice") => Some(&[
            "core",
            "stride",
            "api",
            "container",
            "microservice",
            "identity",
            "attack",
        ]),
        Some(_) => Some(&["core", "stride", "identity", "attack"]),
    }
}

pub fn rules_for_profile(profile: Option<&str>) -> Vec<RuleDef> {
    let all = builtin_rules();
    let Some(packs) = packs_for_profile(profile) else {
        return all;
    };
    all.into_iter()
        .filter(|rule| packs.iter().any(|pack| *pack == pack_of(rule)))
        .collect()
}

pub fn rule_pack_version_for_profile(profile: Option<&str>) -> String {
    match packs_for_profile(profile) {
        None => {
            let rules = builtin_rules();
            let mut packs: Vec<&str> = rules.iter().map(pack_of).collect();
            packs.sort_unstable();
            packs.dedup();
            packs
                .into_iter()
                .map(|p| format!("{p}@1.0.0"))
                .collect::<Vec<_>>()
                .join("+")
        }
        Some(packs) => packs
            .iter()
            .map(|p| format!("{p}@1.0.0"))
            .collect::<Vec<_>>()
            .join("+"),
    }
}

pub fn analyze_model(
    model: &CanonicalModel,
    rules: &[RuleDef],
) -> Result<Vec<CandidateHit>, String> {
    let mut hits = Vec::new();
    for rule in rules {
        if rule.r#match.flow {
            for flow in &model.flows {
                let source = model.elements.iter().find(|e| e.id == flow.source_id);
                let target = model.elements.iter().find(|e| e.id == flow.target_id);
                let depth = traversal_depth(rule);
                let ctx = json!({
                    "element": Value::Null,
                    "flow": flow.as_context(),
                    "source": source.map(|element| element_context(model, element, depth)),
                    "target": target.map(|element| element_context(model, element, depth)),
                    "model": model_view(model),
                });
                if matches_conditions(rule, &ctx)? {
                    let mut ids = vec![
                        flow.id.clone(),
                        flow.source_id.clone(),
                        flow.target_id.clone(),
                    ];
                    ids.sort();
                    hits.push(hit_from_rule(
                        rule,
                        ids,
                        render_template(rule.evidence.template.as_deref(), &ctx),
                        &ctx,
                    ));
                }
            }
        } else {
            for element in &model.elements {
                if !matches_element(rule, element) {
                    continue;
                }
                let incoming: Vec<Value> = model
                    .flows
                    .iter()
                    .filter(|f| f.target_id == element.id)
                    .map(crate::canonical::CanonicalFlow::as_context)
                    .collect();
                let outgoing: Vec<Value> = model
                    .flows
                    .iter()
                    .filter(|f| f.source_id == element.id)
                    .map(crate::canonical::CanonicalFlow::as_context)
                    .collect();
                let depth = traversal_depth(rule);
                let ctx = json!({
                    "element": element_context(model, element, depth),
                    "incoming_flows": incoming,
                    "outgoing_flows": outgoing,
                    "model": model_view(model),
                });
                if matches_conditions(rule, &ctx)? {
                    hits.push(hit_from_rule(
                        rule,
                        vec![element.id.clone()],
                        render_template(rule.evidence.template.as_deref(), &ctx),
                        &ctx,
                    ));
                }
            }
        }
    }
    Ok(hits)
}

fn model_view(model: &CanonicalModel) -> Value {
    json!({
        "id": model.id,
        "name": model.name,
        "environment": model.environment,
        "tags": model.tags,
        "project_id": model.project_id,
        "project": {
            "id": model.project_id,
            "name": model.project_name,
        },
        "assets": model.assets,
        "data": model.data,
    })
}

fn element_context(
    model: &CanonicalModel,
    element: &crate::canonical::CanonicalElement,
    max_depth: u8,
) -> Value {
    let mut view = element_view(model, element);
    let nodes = traverse(model, &element.id, max_depth);
    let reaches_restricted_data = nodes.iter().any(|node| {
        node.get("handles_restricted_data")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    // A credential a component can reach is a route to acting as whoever owns it, which is a
    // different question from reaching restricted data.
    let reaches_credential = nodes.iter().any(|node| {
        node.get("holds_credential")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });
    if let Value::Object(map) = &mut view {
        map.insert(
            "reaches_restricted_data".into(),
            json!(reaches_restricted_data),
        );
        map.insert("reaches_credential".into(), json!(reaches_credential));
        map.insert(
            "traversal".into(),
            json!({ "max_depth": max_depth, "nodes": nodes }),
        );
    }
    view
}

fn traverse(model: &CanonicalModel, start_id: &str, max_depth: u8) -> Vec<Value> {
    let mut visited = HashSet::new();
    visited.insert(start_id.to_string());
    let mut queue = VecDeque::new();
    for (id, direction) in flow_neighbors(model, start_id) {
        if visited.insert(id.clone()) {
            queue.push_back((id, 1_u8, direction));
        }
    }
    let mut nodes = Vec::new();
    while let Some((id, depth, direction)) = queue.pop_front() {
        if depth > max_depth {
            continue;
        }
        if let Some(element) = model.elements.iter().find(|element| element.id == id) {
            let view = element_view(model, element);
            let data = merged_records(
                view.get("data").and_then(Value::as_array),
                &carried_records(model, &element.id),
            );
            let handles_restricted_data = data.iter().any(is_restricted_record);
            let assets_view = view.get("assets").cloned().unwrap_or_else(|| json!([]));
            let all_records: Vec<Value> = assets_view
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .chain(data.iter().cloned())
                .collect();
            nodes.push(json!({
                "id": element.id,
                "name": element.name,
                "type": element.type_name,
                "depth": depth,
                "direction": direction,
                "data": data,
                "assets": assets_view,
                "boundaries": view.get("boundaries").cloned().unwrap_or_else(|| json!([])),
                "handles_restricted_data": handles_restricted_data,
                "holds_credential": has_asset_class(&all_records, "credential") || has_asset_class(&all_records, "key"),
                "holds_privilege": has_asset_class(&all_records, "privilege"),
                "asset_classes": asset_classes(&all_records),
            }));
        }
        if depth == max_depth {
            continue;
        }
        for (next, direction) in flow_neighbors(model, &id) {
            if visited.insert(next.clone()) {
                queue.push_back((next, depth + 1, direction));
            }
        }
    }
    nodes
}

fn carried_records(model: &CanonicalModel, element_id: &str) -> Vec<Value> {
    let mut ids = Vec::new();
    for flow in &model.flows {
        if flow.source_id == element_id || flow.target_id == element_id {
            ids.extend(flow.data_ids.iter().cloned());
        }
    }
    ids.sort();
    ids.dedup();
    model
        .data
        .iter()
        .filter(|item| {
            item.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| ids.iter().any(|wanted| wanted == id))
        })
        .cloned()
        .collect()
}

fn merged_records(linked: Option<&Vec<Value>>, carried: &[Value]) -> Vec<Value> {
    let mut data = linked.cloned().unwrap_or_default();
    for record in carried {
        let id = record.get("id").and_then(Value::as_str);
        let already = id.is_some_and(|id| {
            data.iter()
                .any(|row| row.get("id").and_then(Value::as_str) == Some(id))
        });
        if !already {
            data.push(record.clone());
        }
    }
    data
}

fn flow_neighbors(model: &CanonicalModel, id: &str) -> Vec<(String, &'static str)> {
    let mut neighbors = Vec::new();
    for flow in &model.flows {
        if flow.source_id == id && flow.target_id != id {
            neighbors.push((flow.target_id.clone(), "downstream"));
        } else if flow.target_id == id && flow.source_id != id {
            neighbors.push((flow.source_id.clone(), "upstream"));
        }
    }
    neighbors
}

fn element_view(model: &CanonicalModel, element: &crate::canonical::CanonicalElement) -> Value {
    let mut view = element.as_context();
    let boundaries: Vec<Value> = model
        .boundaries
        .iter()
        .filter(|boundary| element.boundary_ids.iter().any(|id| id == &boundary.id))
        .map(|boundary| json!({ "id": boundary.id, "name": boundary.name }))
        .collect();
    let assets = linked_records(&model.assets, &element.id);
    let data = linked_records(&model.data, &element.id);
    // A credential is not readable data and a privilege is not a credential; the rule context
    // says which is present so a rule can ask for the one it means. The expression language has
    // no array indexing, so these are derived booleans rather than raw lists.
    let all_records: Vec<Value> = assets.iter().chain(data.iter()).cloned().collect();
    let handles_restricted_data = data.iter().any(is_restricted_record);
    let holds_credential =
        has_asset_class(&all_records, "credential") || has_asset_class(&all_records, "key");
    let holds_privilege = has_asset_class(&all_records, "privilege");
    let classes = asset_classes(&all_records);
    if let Value::Object(map) = &mut view {
        map.insert("boundaries".into(), json!(boundaries));
        map.insert("assets".into(), json!(assets));
        map.insert("data".into(), json!(data));
        map.insert(
            "handles_restricted_data".into(),
            json!(handles_restricted_data),
        );
        map.insert("holds_credential".into(), json!(holds_credential));
        map.insert("holds_privilege".into(), json!(holds_privilege));
        map.insert("asset_classes".into(), json!(classes));
    }
    view
}

fn linked_records(items: &[Value], element_id: &str) -> Vec<Value> {
    items
        .iter()
        .filter(|item| record_element_ids(item).iter().any(|id| id == element_id))
        .cloned()
        .collect()
}

fn record_element_ids(item: &Value) -> Vec<String> {
    let mut ids = string_list(item.get("element_ids"));
    if let Some(properties) = item.get("properties") {
        ids.extend(string_list(properties.get("element_ids")));
    }
    ids.sort();
    ids.dedup();
    ids
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A record the model treats as needing protection: an explicit restricted classification or
/// sensitivity, a `high` CIA expectation, or a class that is a key rather than plain data.
/// Credentials, keys and privileges count because losing one is not merely a disclosure -- it is
/// a way to act as someone else, which `docs/03` calls out as its own asset class.
fn is_restricted_record(item: &Value) -> bool {
    const LEVELS: &[&str] = &["confidential", "restricted", "secret", "high"];
    const SECRET_CLASSES: &[&str] = &["credential", "key", "privilege"];
    if ["sensitivity", "classification"].into_iter().any(|key| {
        item.get(key).and_then(Value::as_str).is_some_and(|value| {
            let lower = value.trim().to_ascii_lowercase();
            LEVELS.contains(&lower.as_str())
        })
    }) {
        return true;
    }
    if ["confidentiality", "integrity", "availability"]
        .into_iter()
        .any(|key| {
            item.get(key)
                .and_then(Value::as_str)
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("high"))
        })
    {
        return true;
    }
    item.get("asset_class")
        .and_then(Value::as_str)
        .is_some_and(|value| SECRET_CLASSES.contains(&value.trim().to_ascii_lowercase().as_str()))
}

/// True when any record on this element is of the given asset class.
fn has_asset_class(records: &[Value], class: &str) -> bool {
    records.iter().any(|item| {
        item.get("asset_class")
            .and_then(Value::as_str)
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(class))
    })
}

/// The asset classes on an element, sorted and de-duplicated for the rule context.
fn asset_classes(records: &[Value]) -> Vec<String> {
    let mut classes: Vec<String> = records
        .iter()
        .filter_map(|item| item.get("asset_class").and_then(Value::as_str))
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    classes.sort();
    classes.dedup();
    classes
}

fn matches_element(rule: &RuleDef, element: &crate::canonical::CanonicalElement) -> bool {
    let mut types = rule.r#match.element_types.clone();
    if let Some(t) = &rule.r#match.element_type {
        types.push(t.clone());
    }
    if types.is_empty() {
        return true;
    }
    types
        .iter()
        .any(|t| t == &element.type_name || element.subtype.as_deref() == Some(t.as_str()))
}

fn matches_conditions(rule: &RuleDef, ctx: &Value) -> Result<bool, String> {
    for cond in &rule.conditions.all {
        if !eval_bool(&cond.expr, ctx).map_err(|e| e.to_string())? {
            return Ok(false);
        }
    }
    if !rule.conditions.any.is_empty() {
        let mut any = false;
        for cond in &rule.conditions.any {
            if eval_bool(&cond.expr, ctx).map_err(|e| e.to_string())? {
                any = true;
                break;
            }
        }
        if !any {
            return Ok(false);
        }
    }
    Ok(true)
}

fn hit_from_rule(
    rule: &RuleDef,
    affected: Vec<String>,
    evidence_text: String,
    ctx: &Value,
) -> CandidateHit {
    let fingerprint = fingerprint(&rule.id, &rule.version, &affected);
    let title = rule
        .threat
        .title
        .clone()
        .or_else(|| rule.name.clone())
        .unwrap_or_else(|| rule.id.clone());
    CandidateHit {
        rule_id: rule.id.clone(),
        rule_version: rule.version.clone(),
        library_id: rule.threat.library_id.clone(),
        title,
        severity: rule.threat.severity.clone(),
        confidence: 0.85,
        fingerprint,
        affected_element_ids: affected,
        evidence: json!({ "text": evidence_text }),
        recommendations: rule
            .recommendations
            .iter()
            .map(RuleRecommendation::as_text)
            .collect(),
        explanation: json!({
            "rule_id": rule.id,
            "rule_version": rule.version,
            "conditions": rule.conditions,
            "context": ctx,
            "stride": rule.threat.stride,
        }),
        taxonomy: rule.threat.taxonomy.clone(),
    }
}

pub fn fingerprint(rule_id: &str, version: &str, affected: &[String]) -> String {
    let mut ids = affected.to_vec();
    ids.sort();
    let raw = format!("{rule_id}|{version}|{}", ids.join(","));
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

fn render_template(template: Option<&str>, ctx: &Value) -> String {
    let Some(mut text) = template.map(str::to_string) else {
        return "Rule matched.".to_string();
    };
    if let Some(element) = ctx.get("element") {
        if let Some(name) = element.get("name").and_then(Value::as_str) {
            text = text.replace("{{element.name}}", name);
        }
    }
    if let Some(flow) = ctx.get("flow") {
        if let Some(id) = flow.get("id").and_then(Value::as_str) {
            text = text.replace("{{flow.id}}", id);
        }
        if let Some(protocol) = flow.get("protocol").and_then(Value::as_str) {
            text = text.replace("{{flow.protocol}}", protocol);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_model_produces_missing_auth_candidate() {
        let yaml = include_str!("../../examples/example-threat-model.yaml");
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rules = builtin_rules();
        let hits = analyze_model(&model, &rules).unwrap();
        assert!(
            hits.iter()
                .any(|h| h.rule_id == "api.missing-authentication"),
            "expected missing-authentication hit, got {hits:?}"
        );
    }

    #[test]
    fn negative_authenticated_api_does_not_match() {
        let mut model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        for el in &mut model.elements {
            if el.id == "api" {
                el.properties =
                    json!({"internet_exposed": true, "authentication": {"required": true}});
            }
        }
        let rule = parse_rule(include_str!(
            "../../rules/example-api-missing-authentication.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn privileged_container_matches() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: k8s
elements:
  - id: api
    type: microservice
    name: Worker
    properties: { privileged: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.elevation-privileged-workload.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn public_store_is_information_disclosure() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: store
    type: data_store
    name: Records
    properties: { public: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.disclosure-public-data-store.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "information-disclosure");
        assert_eq!(hits[0].library_id.as_deref(), Some("public-data-store"));
        assert!(hits[0]
            .recommendations
            .iter()
            .any(|t| t.contains("private-data-store")));
    }

    #[test]
    fn private_store_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: store
    type: data_store
    name: Records
    properties: { public: false }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.disclosure-public-data-store.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn privileged_process_is_elevation() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: proc
    type: process
    name: Worker
    properties: { privileged: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.elevation-privileged-workload.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "elevation-of-privilege");
        assert_eq!(hits[0].library_id.as_deref(), Some("privileged-workload"));
        assert!(hits[0]
            .recommendations
            .iter()
            .any(|t| t.contains("non-privileged-workload")));
    }

    #[test]
    fn unprivileged_process_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: proc
    type: process
    name: Worker
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.elevation-privileged-workload.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn internet_mass_assignment_is_tampering() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: proc
    type: process
    name: API
    properties: { internet_exposed: true, mass_assignment: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.tampering-mass-assignment.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "tampering");
        assert_eq!(hits[0].library_id.as_deref(), Some("mass-assignment"));
        assert!(hits[0]
            .recommendations
            .iter()
            .any(|t| t.contains("allowlist-mass-assignment")));
    }

    #[test]
    fn mass_assignment_without_internet_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: sdl
elements:
  - id: proc
    type: process
    name: API
    properties: { mass_assignment: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.tampering-mass-assignment.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn web_api_profile_does_not_double_count_stride_tie_library_ids() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: web
elements:
  - id: proc
    type: process
    name: API
    properties: { internet_exposed: true, mass_assignment: true, privileged: true }
  - id: store
    type: data_store
    name: Records
    properties: { public: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &rules_for_profile(Some("web-api"))).unwrap();
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        for hit in &hits {
            if let Some(id) = hit.library_id.as_deref() {
                *counts.entry(id).or_default() += 1;
            }
        }
        assert_eq!(
            counts.get("mass-assignment").copied(),
            Some(1),
            "{counts:?}"
        );
        assert_eq!(
            counts.get("public-data-store").copied(),
            Some(1),
            "{counts:?}"
        );
        assert_eq!(
            counts.get("privileged-workload").copied(),
            Some(1),
            "{counts:?}"
        );
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(!ids.contains(&"api.mass-assignment"), "{ids:?}");
        assert!(!ids.contains(&"cloud.public-data-store"), "{ids:?}");
        assert!(!ids.contains(&"container.privileged-workload"), "{ids:?}");
    }

    #[test]
    fn missing_csrf_is_negative_when_protection_defaults_on() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: web
elements:
  - id: app
    type: application
    name: Portal
    properties: { internet_exposed: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule =
            parse_rule(include_str!("../../rules/web.missing-csrf-protection.yaml")).unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn unencrypted_trust_boundary_crossing_matches() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: crossing
elements:
  - id: internet
    type: external_entity
    name: User
  - id: api
    type: process
    name: API
flows:
  - id: flow-1
    source_id: internet
    target_id: api
    protocol: HTTP
    encryption: { enabled: false }
    properties: { crosses_trust_boundary: true }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/core.trust-boundary-crossing-unencrypted.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn project_name_is_available_to_rule_expressions() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: api
elements:
  - id: api
    type: process
    name: API
flows: []
boundaries: []
"#;
        let mut model = CanonicalModel::from_yaml(yaml).unwrap();
        model.project_id = Some("p1".into());
        model.project_name = Some("Payments".into());
        let rule = parse_rule(
            r#"
id: test.project-name
version: 1.0.0
name: Payments project
scope:
  primary: process
match:
  element_type: process
conditions:
  all:
    - expr: model.project.name == "Payments"
threat:
  title: Payments process
  severity: low
"#,
        )
        .unwrap();
        let hits = analyze_model(&model, std::slice::from_ref(&rule)).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(
            hits[0].explanation["context"]["model"]["project"]["name"],
            "Payments"
        );
        assert_eq!(
            hits[0].explanation["context"]["model"]["project"]["id"],
            "p1"
        );
        model.project_name = None;
        let misses = analyze_model(&model, std::slice::from_ref(&rule)).unwrap();
        assert!(misses.is_empty(), "{misses:?}");
    }

    #[test]
    fn encrypted_trust_boundary_crossing_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: crossing
elements:
  - id: internet
    type: external_entity
    name: User
  - id: api
    type: process
    name: API
flows:
  - id: flow-1
    source_id: internet
    target_id: api
    protocol: HTTPS
    encryption: { enabled: true }
    properties: { crosses_trust_boundary: true }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/core.trust-boundary-crossing-unencrypted.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn unencrypted_classified_flow_is_high_disclosure_not_the_generic_flow() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: classified
elements:
  - id: api
    type: process
    name: API
  - id: store
    type: data_store
    name: Store
flows:
  - id: flow-1
    source_id: api
    target_id: store
    protocol: HTTP
    encryption: { enabled: false }
    properties: { classification: restricted, confidentiality: high }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &builtin_rules()).unwrap();
        let ids: Vec<_> = hits.iter().map(|hit| hit.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"core.disclosure-unencrypted-classified-flow"),
            "{ids:?}"
        );
        assert!(!ids.contains(&"core.unencrypted-data-flow"), "{ids:?}");
        let hit = hits
            .iter()
            .find(|hit| hit.rule_id == "core.disclosure-unencrypted-classified-flow")
            .unwrap();
        assert_eq!(hit.severity, "high");
        assert!(hit
            .recommendations
            .iter()
            .any(|text| text == "Apply control `encrypt-in-transit`"));
    }

    #[test]
    fn unencrypted_unclassified_flow_stays_on_the_generic_rule() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: plain
elements:
  - id: api
    type: process
    name: API
  - id: store
    type: data_store
    name: Store
flows:
  - id: flow-1
    source_id: api
    target_id: store
    protocol: HTTP
    encryption: { enabled: false }
    properties: { classification: public, confidentiality: low }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &builtin_rules()).unwrap();
        let ids: Vec<_> = hits.iter().map(|hit| hit.rule_id.as_str()).collect();
        assert!(ids.contains(&"core.unencrypted-data-flow"), "{ids:?}");
        assert!(
            !ids.contains(&"core.disclosure-unencrypted-classified-flow"),
            "{ids:?}"
        );
    }

    #[test]
    fn high_integrity_flow_without_authentication_is_tampering() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: integrity
elements:
  - id: api
    type: process
    name: API
  - id: store
    type: data_store
    name: Store
flows:
  - id: flow-1
    source_id: api
    target_id: store
    protocol: HTTPS
    authentication: { required: false }
    encryption: { enabled: true }
    properties: { integrity: high }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &builtin_rules()).unwrap();
        let hit = hits
            .iter()
            .find(|hit| hit.rule_id == "stride.tampering-unauthenticated-integrity")
            .unwrap_or_else(|| panic!("{hits:?}"));
        assert_eq!(hit.severity, "high");
        assert_eq!(
            hit.library_id.as_deref(),
            Some("unauthenticated-high-integrity")
        );
        assert!(hit
            .recommendations
            .iter()
            .any(|text| text == "Apply control `authenticate-high-integrity`"));
    }

    #[test]
    fn high_availability_flow_without_target_rate_limit_is_denial_of_service() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: availability
elements:
  - id: api
    type: process
    name: API
    properties: { internet_exposed: false, rate_limiting: false }
  - id: store
    type: data_store
    name: Store
    properties: { internet_exposed: false, rate_limiting: false }
flows:
  - id: flow-1
    source_id: api
    target_id: store
    protocol: SQL
    properties: { availability: high }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &builtin_rules()).unwrap();
        let hit = hits
            .iter()
            .find(|hit| hit.rule_id == "stride.dos-high-availability-unrated")
            .unwrap_or_else(|| panic!("{hits:?}"));
        assert_eq!(hit.severity, "high");
        assert_eq!(hit.library_id.as_deref(), Some("missing-rate-limit"));
        assert!(hit
            .recommendations
            .iter()
            .any(|text| text == "Apply control `rate-limiting`"));
        assert!(!hits
            .iter()
            .any(|hit| hit.rule_id == "stride.dos-missing-rate-limit"));
    }

    #[test]
    fn missing_audit_logging_is_repudiation() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: api
elements:
  - id: api
    type: process
    name: API
    properties: { internet_exposed: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.repudiation-missing-audit.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "repudiation");
    }

    #[test]
    fn audit_logging_present_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: api
elements:
  - id: api
    type: process
    name: API
    properties: { internet_exposed: true, audit_logging: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.repudiation-missing-audit.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn missing_rate_limiting_is_denial_of_service() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: api
elements:
  - id: api
    type: api_endpoint
    name: Checkout
    properties: { internet_exposed: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.dos-missing-rate-limit.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "denial-of-service");
    }

    #[test]
    fn rate_limiting_present_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: api
elements:
  - id: api
    type: api_endpoint
    name: Checkout
    properties: { internet_exposed: true, rate_limiting: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.dos-missing-rate-limit.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn unauthenticated_service_mesh_is_spoofing() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: mesh
elements:
  - id: orders
    type: microservice
    name: Orders
  - id: billing
    type: microservice
    name: Billing
flows:
  - id: flow-1
    source_id: orders
    target_id: billing
    protocol: gRPC
    authentication: { required: false }
    encryption: { enabled: true }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.spoofing-unauthenticated-mesh.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].explanation["stride"], "spoofing");
    }

    #[test]
    fn authenticated_service_mesh_is_negative() {
        let yaml = r#"
schema_version: "1.0"
id: tm
name: mesh
elements:
  - id: orders
    type: microservice
    name: Orders
  - id: billing
    type: microservice
    name: Billing
flows:
  - id: flow-1
    source_id: orders
    target_id: billing
    protocol: gRPC
    authentication: { required: true }
    encryption: { enabled: true }
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let rule = parse_rule(include_str!(
            "../../rules/stride.spoofing-unauthenticated-mesh.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&model, &[rule]).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn tie_rules_bind_matching_library_and_controls() {
        let public = parse_rule(include_str!(
            "../../rules/stride.disclosure-public-data-store.yaml"
        ))
        .unwrap();
        assert_eq!(
            public.threat.library_id.as_deref(),
            Some("public-data-store")
        );
        assert_eq!(
            public.threat.stride.as_deref(),
            Some("information-disclosure")
        );
        assert!(public.recommendations.iter().any(|r| match r {
            RuleRecommendation::Control { control_id } => control_id == "private-data-store",
            _ => false,
        }));

        let privileged = parse_rule(include_str!(
            "../../rules/stride.elevation-privileged-workload.yaml"
        ))
        .unwrap();
        assert_eq!(
            privileged.threat.library_id.as_deref(),
            Some("privileged-workload")
        );
        assert_eq!(
            privileged.threat.stride.as_deref(),
            Some("elevation-of-privilege")
        );
        assert!(privileged.recommendations.iter().any(|r| match r {
            RuleRecommendation::Control { control_id } => control_id == "non-privileged-workload",
            _ => false,
        }));

        let mass = parse_rule(include_str!(
            "../../rules/stride.tampering-mass-assignment.yaml"
        ))
        .unwrap();
        assert_eq!(mass.threat.library_id.as_deref(), Some("mass-assignment"));
        assert_eq!(mass.threat.stride.as_deref(), Some("tampering"));
        assert!(mass.recommendations.iter().any(|r| match r {
            RuleRecommendation::Control { control_id } => control_id == "allowlist-mass-assignment",
            _ => false,
        }));
    }

    fn rule_ids(profile: Option<&str>) -> Vec<String> {
        rules_for_profile(profile)
            .into_iter()
            .map(|rule| rule.id)
            .collect()
    }

    #[test]
    fn modeling_profile_selects_the_matching_rule_packs() {
        let sdl = rule_ids(Some("sdl"));
        assert!(sdl.contains(&"core.trust-boundary-crossing-unencrypted".into()));
        assert!(sdl.contains(&"stride.spoofing-unauthenticated-entry".into()));
        assert!(!sdl.contains(&"web.missing-csrf-protection".into()));
        assert!(sdl.contains(&"stride.tampering-mass-assignment".into()));
        assert!(sdl.contains(&"stride.disclosure-public-data-store".into()));
        assert!(sdl.contains(&"stride.elevation-privileged-workload".into()));
        assert!(!sdl.contains(&"cloud.public-data-store".into()));
        assert!(!sdl.contains(&"api.mass-assignment".into()));
        assert!(!sdl.contains(&"container.privileged-workload".into()));
        assert!(!sdl.contains(&"stride.spoofing-unauthenticated-mesh".into()));
        assert!(!sdl.contains(&"api.missing-authentication".into()));
        assert!(!sdl.contains(&"api.missing-authorization".into()));
        assert!(!sdl.contains(&"web.insecure-cookies".into()));
        assert!(!sdl.contains(&"microservice.missing-mtls".into()));

        let web = rule_ids(Some("web-api"));
        assert!(web.contains(&"api.missing-authentication".into()));
        assert!(web.contains(&"api.missing-authorization".into()));
        assert!(web.contains(&"web.missing-csrf-protection".into()));
        assert!(web.contains(&"web.insecure-cookies".into()));
        assert!(web.contains(&"stride.spoofing-unauthenticated-entry".into()));
        assert!(web.contains(&"stride.disclosure-public-data-store".into()));
        assert!(web.contains(&"stride.elevation-privileged-workload".into()));
        assert!(!web.contains(&"stride.spoofing-unauthenticated-mesh".into()));
        assert!(!web.contains(&"microservice.missing-mtls".into()));

        let cloud = rule_ids(Some("cloud"));
        assert!(cloud.contains(&"stride.disclosure-public-data-store".into()));
        assert!(cloud.contains(&"stride.elevation-privileged-workload".into()));
        assert!(cloud.contains(&"stride.tampering-mass-assignment".into()));
        assert!(cloud.contains(&"core.unencrypted-data-flow".into()));
        assert!(cloud.contains(&"cloud.unencrypted-data-store".into()));
        assert!(cloud.contains(&"cloud.exposed-queue".into()));
        assert!(cloud.contains(&"cloud.component-outside-zone".into()));
        assert!(cloud.contains(&"container.host-network".into()));
        assert!(!cloud.contains(&"cloud.public-data-store".into()));
        assert!(!cloud.contains(&"web.missing-csrf-protection".into()));
        assert!(!cloud.contains(&"api.missing-authorization".into()));
        assert!(!cloud.contains(&"web.insecure-cookies".into()));
        assert!(!cloud.contains(&"microservice.missing-mtls".into()));
        assert!(!cloud.contains(&"stride.spoofing-unauthenticated-mesh".into()));

        let services = rule_ids(Some("microservice"));
        assert!(services.contains(&"stride.spoofing-unauthenticated-mesh".into()));
        assert!(services.contains(&"stride.elevation-privileged-workload".into()));
        assert!(services.contains(&"stride.disclosure-public-data-store".into()));
        assert!(services.contains(&"api.missing-authentication".into()));
        assert!(services.contains(&"container.host-network".into()));
        assert!(services.contains(&"api.missing-authorization".into()));
        assert!(services.contains(&"microservice.missing-mtls".into()));
        assert!(!services.contains(&"cloud.unencrypted-data-store".into()));
        assert!(!services.contains(&"web.missing-csrf-protection".into()));
        assert!(!services.contains(&"web.insecure-cookies".into()));
    }

    #[test]
    fn unset_profile_keeps_the_full_builtin_pack() {
        let all = rule_ids(None);
        assert_eq!(all.len(), builtin_rules().len());
        assert!(all.contains(&"web.missing-csrf-protection".into()));
        assert!(all.contains(&"stride.disclosure-public-data-store".into()));
        assert!(all.contains(&"stride.elevation-privileged-workload".into()));
        assert!(all.contains(&"stride.tampering-mass-assignment".into()));
        assert!(all.contains(&"stride.spoofing-unauthenticated-mesh".into()));
        assert!(all.contains(&"cloud.unencrypted-data-store".into()));
        assert!(all.contains(&"container.host-network".into()));
    }

    #[test]
    fn mesh_spoofing_belongs_to_the_microservice_pack() {
        let mesh = builtin_rules()
            .into_iter()
            .find(|r| r.id == "stride.spoofing-unauthenticated-mesh")
            .expect("mesh rule");
        assert_eq!(pack_of(&mesh), "microservice");
        let entry = builtin_rules()
            .into_iter()
            .find(|r| r.id == "stride.spoofing-unauthenticated-entry")
            .expect("entry rule");
        assert_eq!(pack_of(&entry), "stride");
        assert!(
            entry
                .threat
                .taxonomy
                .iter()
                .any(|mapping| mapping.scheme == "ATT&CK" && mapping.key == "T1190"),
            "{:?}",
            entry.threat.taxonomy
        );
    }

    #[test]
    fn rule_pack_version_lists_selected_packs() {
        let sdl = rule_pack_version_for_profile(Some("sdl"));
        assert_eq!(sdl, "core@1.0.0+stride@1.0.0+identity@1.0.0+attack@1.0.0");
        let web = rule_pack_version_for_profile(Some("web-api"));
        assert!(web.contains("web@1.0.0"));
        assert!(web.contains("api@1.0.0"));
        assert!(web.contains("identity@1.0.0"));
        assert!(web.contains("attack@1.0.0"));
        assert!(!web.contains("cloud@"));
    }

    #[test]
    fn cloud_and_microservice_profiles_hit_their_distinct_rules() {
        let cloud_yaml = r#"
schema_version: "1.0"
id: tm-cloud
name: cloud
elements:
  - id: store
    type: data_store
    name: Bucket
    properties: { public: true }
  - id: worker
    type: microservice
    name: Worker
    properties: { privileged: true }
flows: []
boundaries: []
"#;
        let cloud = CanonicalModel::from_yaml(cloud_yaml).unwrap();
        let cloud_hits = analyze_model(&cloud, &rules_for_profile(Some("cloud"))).unwrap();
        let cloud_ids: Vec<_> = cloud_hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(
            cloud_ids.contains(&"stride.disclosure-public-data-store"),
            "{cloud_ids:?}"
        );
        assert!(
            cloud_ids.contains(&"stride.elevation-privileged-workload"),
            "{cloud_ids:?}"
        );
        assert!(
            cloud_ids.contains(&"cloud.unencrypted-data-store"),
            "{cloud_ids:?}"
        );
        assert!(
            cloud_ids.contains(&"cloud.component-outside-zone"),
            "{cloud_ids:?}"
        );
        assert!(
            !cloud_ids.contains(&"cloud.public-data-store"),
            "{cloud_ids:?}"
        );
        assert!(
            !cloud_ids.contains(&"web.missing-csrf-protection"),
            "{cloud_ids:?}"
        );
        assert!(
            !cloud_ids.contains(&"stride.spoofing-unauthenticated-mesh"),
            "{cloud_ids:?}"
        );

        let mesh_yaml = r#"
schema_version: "1.0"
id: tm-mesh
name: mesh
elements:
  - id: orders
    type: microservice
    name: Orders
  - id: billing
    type: microservice
    name: Billing
  - id: gateway
    type: api_endpoint
    name: Gateway
    properties:
      internet_exposed: true
      authentication: { required: false }
flows:
  - id: f1
    source_id: orders
    target_id: billing
    protocol: gRPC
    authentication: { required: false }
boundaries: []
"#;
        let mesh = CanonicalModel::from_yaml(mesh_yaml).unwrap();
        let mesh_hits = analyze_model(&mesh, &rules_for_profile(Some("microservice"))).unwrap();
        let mesh_ids: Vec<_> = mesh_hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(
            mesh_ids.contains(&"stride.spoofing-unauthenticated-mesh"),
            "{mesh_ids:?}"
        );
        assert!(
            mesh_ids.contains(&"api.missing-authentication"),
            "{mesh_ids:?}"
        );
        assert!(
            !mesh_ids.contains(&"stride.disclosure-public-data-store"),
            "{mesh_ids:?}"
        );
        assert!(
            !mesh_ids.contains(&"web.missing-csrf-protection"),
            "{mesh_ids:?}"
        );

        let sdl_hits = analyze_model(&mesh, &rules_for_profile(Some("sdl"))).unwrap();
        let sdl_ids: Vec<_> = sdl_hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(
            !sdl_ids.contains(&"stride.spoofing-unauthenticated-mesh"),
            "{sdl_ids:?}"
        );
        assert!(
            !sdl_ids.contains(&"api.missing-authentication"),
            "{sdl_ids:?}"
        );
    }

    #[test]
    fn cloud_pack_hits_unencrypted_store_exposed_queue_and_outside_zone() {
        let yaml = r#"
schema_version: "1.0"
id: tm-cloud-pack
name: cloud
elements:
  - id: store
    type: data_store
    name: Bucket
  - id: bus
    type: queue
    name: Bus
    properties:
      internet_exposed: true
      authentication: { required: false }
  - id: worker
    type: microservice
    name: Worker
  - id: edge
    type: api_endpoint
    name: Gateway
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &rules_for_profile(Some("cloud"))).unwrap();
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ids.contains(&"cloud.unencrypted-data-store"), "{ids:?}");
        assert!(ids.contains(&"cloud.exposed-queue"), "{ids:?}");
        assert!(ids.contains(&"cloud.component-outside-zone"), "{ids:?}");
        assert!(!ids.contains(&"cloud.public-data-store"), "{ids:?}");
        let outside: Vec<_> = hits
            .iter()
            .filter(|h| h.rule_id == "cloud.component-outside-zone")
            .flat_map(|h| h.affected_element_ids.iter().map(String::as_str))
            .collect();
        assert!(outside.contains(&"store"), "{outside:?}");
        assert!(outside.contains(&"bus"), "{outside:?}");
        assert!(outside.contains(&"worker"), "{outside:?}");
        assert!(!outside.contains(&"edge"), "{outside:?}");
        let unencrypted = hits
            .iter()
            .find(|h| h.rule_id == "cloud.unencrypted-data-store")
            .expect("unencrypted store");
        assert_eq!(
            unencrypted.library_id.as_deref(),
            Some("missing-encryption-at-rest")
        );
        assert!(unencrypted
            .recommendations
            .iter()
            .any(|text| text.contains("encrypt-at-rest")));
        assert!(
            !unencrypted
                .taxonomy
                .iter()
                .any(|mapping| mapping.scheme == "ATT&CK"),
            "{:?}",
            unencrypted.taxonomy
        );
    }

    #[test]
    fn cloud_pack_is_negative_when_encrypted_internal_and_in_zone() {
        let yaml = r#"
schema_version: "1.0"
id: tm-cloud-ok
name: cloud
elements:
  - id: store
    type: data_store
    name: Bucket
    boundary_ids: [vpc]
    properties:
      encryption: { at_rest: true }
  - id: bus
    type: queue
    name: Bus
    boundary_ids: [vpc]
    properties:
      internet_exposed: false
      authentication: { required: false }
  - id: worker
    type: microservice
    name: Worker
    boundary_ids: [vpc]
flows: []
boundaries:
  - id: vpc
    name: VPC
    member_ids: [store, bus, worker]
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        assert_eq!(
            model
                .elements
                .iter()
                .find(|el| el.id == "store")
                .unwrap()
                .boundary_ids,
            vec!["vpc"]
        );
        let hits = analyze_model(&model, &rules_for_profile(Some("cloud"))).unwrap();
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(!ids.contains(&"cloud.unencrypted-data-store"), "{ids:?}");
        assert!(!ids.contains(&"cloud.exposed-queue"), "{ids:?}");
        assert!(!ids.contains(&"cloud.component-outside-zone"), "{ids:?}");
        assert!(!ids.contains(&"container.host-network"), "{ids:?}");
    }

    #[test]
    fn container_pack_hits_host_network_not_retired_privileged_id() {
        let yaml = r#"
schema_version: "1.0"
id: tm-hostnet
name: mesh
elements:
  - id: worker
    type: microservice
    name: Worker
    properties: { host_network: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &rules_for_profile(Some("microservice"))).unwrap();
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ids.contains(&"container.host-network"), "{ids:?}");
        assert!(!ids.contains(&"container.privileged-workload"), "{ids:?}");
        assert!(!ids.contains(&"cloud.unencrypted-data-store"), "{ids:?}");
        let hit = hits
            .iter()
            .find(|h| h.rule_id == "container.host-network")
            .expect("host network");
        assert_eq!(hit.library_id.as_deref(), Some("host-network-workload"));
        assert!(hit
            .recommendations
            .iter()
            .any(|text| text.contains("restrict-host-network")));
        assert!(
            !hit.taxonomy
                .iter()
                .any(|mapping| mapping.scheme == "ATT&CK"),
            "{:?}",
            hit.taxonomy
        );
    }

    #[test]
    fn web_api_profile_does_not_load_cloud_container_builtin_rules() {
        let yaml = r#"
schema_version: "1.0"
id: tm-web
name: web
elements:
  - id: store
    type: data_store
    name: Records
    properties: { public: true }
  - id: worker
    type: process
    name: Worker
    properties: { host_network: true }
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &rules_for_profile(Some("web-api"))).unwrap();
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"stride.disclosure-public-data-store"),
            "{ids:?}"
        );
        assert!(!ids.contains(&"cloud.unencrypted-data-store"), "{ids:?}");
        assert!(!ids.contains(&"cloud.component-outside-zone"), "{ids:?}");
        assert!(!ids.contains(&"container.host-network"), "{ids:?}");
    }

    #[test]
    fn csrf_rule_binds_csrf_library_and_control() {
        let csrf =
            parse_rule(include_str!("../../rules/web.missing-csrf-protection.yaml")).unwrap();
        assert_eq!(
            csrf.threat.library_id.as_deref(),
            Some("missing-csrf-protection")
        );
        assert!(csrf.recommendations.iter().any(|r| match r {
            RuleRecommendation::Control { control_id } => control_id == "csrf-protection",
            _ => false,
        }));
    }

    #[test]
    fn web_api_and_microservice_packs_hit_independent_evidence_bound_rules() {
        let yaml = r#"
schema_version: "1.0"
id: tm-web-api-ms
name: packs
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties:
      internet_exposed: true
      authentication: { required: true }
      authorization: { required: false }
  - id: app
    type: application
    name: Portal
    properties:
      internet_exposed: true
      csrf_protection: false
      secure_cookies: false
  - id: worker
    type: microservice
    name: Worker
    properties:
      mtls: false
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let web_hits = analyze_model(&model, &rules_for_profile(Some("web-api"))).unwrap();
        let web_ids: Vec<_> = web_hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(
            web_ids.contains(&"api.missing-authorization"),
            "{web_ids:?}"
        );
        assert!(
            web_ids.contains(&"web.missing-csrf-protection"),
            "{web_ids:?}"
        );
        assert!(web_ids.contains(&"web.insecure-cookies"), "{web_ids:?}");
        assert!(
            !web_ids.contains(&"microservice.missing-mtls"),
            "{web_ids:?}"
        );
        let authz = web_hits
            .iter()
            .find(|h| h.rule_id == "api.missing-authorization")
            .expect("authz");
        assert_eq!(authz.library_id.as_deref(), Some("missing-authorization"));
        assert!(authz
            .recommendations
            .iter()
            .any(|text| text.contains("authorization-required")));
        assert!(
            !authz
                .taxonomy
                .iter()
                .any(|mapping| mapping.scheme == "ATT&CK"),
            "{:?}",
            authz.taxonomy
        );

        let ms_hits = analyze_model(&model, &rules_for_profile(Some("microservice"))).unwrap();
        let ms_ids: Vec<_> = ms_hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(ms_ids.contains(&"api.missing-authorization"), "{ms_ids:?}");
        assert!(ms_ids.contains(&"microservice.missing-mtls"), "{ms_ids:?}");
        assert!(!ms_ids.contains(&"web.insecure-cookies"), "{ms_ids:?}");
        let mtls = ms_hits
            .iter()
            .find(|h| h.rule_id == "microservice.missing-mtls")
            .expect("mtls");
        assert_eq!(mtls.library_id.as_deref(), Some("missing-mtls"));
        assert!(mtls
            .recommendations
            .iter()
            .any(|text| text.contains("require-mtls")));
    }

    #[test]
    fn web_api_pack_is_negative_when_authz_cookies_and_csrf_default_on() {
        let yaml = r#"
schema_version: "1.0"
id: tm-web-ok
name: ok
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties:
      internet_exposed: true
      authentication: { required: true }
  - id: app
    type: application
    name: Portal
    properties:
      internet_exposed: true
  - id: worker
    type: microservice
    name: Worker
flows: []
boundaries: []
"#;
        let model = CanonicalModel::from_yaml(yaml).unwrap();
        let hits = analyze_model(&model, &builtin_rules()).unwrap();
        let ids: Vec<_> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        assert!(!ids.contains(&"api.missing-authorization"), "{ids:?}");
        assert!(!ids.contains(&"web.missing-csrf-protection"), "{ids:?}");
        assert!(!ids.contains(&"web.insecure-cookies"), "{ids:?}");
        assert!(!ids.contains(&"microservice.missing-mtls"), "{ids:?}");
    }

    #[test]
    fn restricted_data_on_an_internet_element_is_information_disclosure() {
        let exposed = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm-data
name: Data
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties:
      internet_exposed: true
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
    element_ids: ["api"]
"#,
        )
        .unwrap();
        let rule = parse_rule(
            r#"
id: stride.disclosure-restricted-data
version: 1.0.0
match:
  element_type: api_endpoint
conditions:
  all:
    - expr: element.internet_exposed == true
    - expr: element.handles_restricted_data == true
threat:
  library_id: restricted-data-exposure
  severity: high
  stride: information-disclosure
evidence:
  template: "{{element.name}} is internet exposed and linked to restricted data."
"#,
        )
        .unwrap();
        let hits = analyze_model(&exposed, std::slice::from_ref(&rule)).unwrap();
        assert!(
            hits.iter()
                .any(|hit| hit.rule_id == "stride.disclosure-restricted-data"),
            "{hits:?}"
        );

        let internal = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm-data
name: Data
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties:
      internet_exposed: false
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
    element_ids: ["api"]
"#,
        )
        .unwrap();
        let hits = analyze_model(&internal, std::slice::from_ref(&rule)).unwrap();
        assert!(hits.is_empty(), "{hits:?}");

        let shipped = parse_rule(include_str!(
            "../../rules/stride.disclosure-restricted-data.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&exposed, std::slice::from_ref(&shipped)).unwrap();
        assert!(
            hits.iter().any(|hit| {
                hit.recommendations
                    .iter()
                    .any(|text| text == "Apply control `isolate-restricted-data`")
            }),
            "{hits:?}"
        );
    }

    #[test]
    fn internet_element_reaching_restricted_data_within_depth_is_disclosure() {
        let rule = parse_rule(
            r#"
id: stride.disclosure-reachable-restricted-data
version: 1.0.0
scope:
  max_depth: 3
match:
  element_type: api_endpoint
conditions:
  all:
    - expr: element.internet_exposed == true
    - expr: element.reaches_restricted_data == true
    - expr: element.handles_restricted_data == false
threat:
  library_id: reachable-restricted-data
  severity: high
  stride: information-disclosure
"#,
        )
        .unwrap();
        let near = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: Near
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties: { internet_exposed: true }
  - id: hop
    type: process
    name: Worker
  - id: store
    type: data_store
    name: Orders DB
flows:
  - id: f1
    source_id: api
    target_id: hop
    protocol: https
  - id: f2
    source_id: hop
    target_id: store
    protocol: sql
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
    element_ids: ["store"]
"#,
        )
        .unwrap();
        let hits = analyze_model(&near, std::slice::from_ref(&rule)).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].affected_element_ids, vec!["api".to_string()]);
        let nodes = hits[0].explanation["context"]["element"]["traversal"]["nodes"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            nodes
                .iter()
                .any(|node| node["id"] == "store" && node["depth"] == 2),
            "{nodes:?}"
        );

        let far = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: Far
elements:
  - id: api
    type: api_endpoint
    name: Orders API
    properties: { internet_exposed: true }
  - id: a
    type: process
    name: A
  - id: b
    type: process
    name: B
  - id: c
    type: process
    name: C
  - id: store
    type: data_store
    name: Orders DB
flows:
  - id: f1
    source_id: api
    target_id: a
    protocol: https
  - id: f2
    source_id: a
    target_id: b
    protocol: https
  - id: f3
    source_id: b
    target_id: c
    protocol: https
  - id: f4
    source_id: c
    target_id: store
    protocol: sql
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
    element_ids: ["store"]
"#,
        )
        .unwrap();
        let hits = analyze_model(&far, std::slice::from_ref(&rule)).unwrap();
        assert!(hits.is_empty(), "{hits:?}");

        let upstream = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: Upstream
elements:
  - id: store
    type: data_store
    name: Orders DB
  - id: api
    type: api_endpoint
    name: Orders API
    properties: { internet_exposed: true }
flows:
  - id: f1
    source_id: store
    target_id: api
    protocol: sql
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
    element_ids: ["store"]
"#,
        )
        .unwrap();
        let hits = analyze_model(&upstream, std::slice::from_ref(&rule)).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(
            hits[0].explanation["context"]["element"]["traversal"]["nodes"]
                .as_array()
                .is_some_and(|nodes| nodes.iter().any(|node| node["direction"] == "upstream")),
            "{hits:?}"
        );

        let shipped = parse_rule(include_str!(
            "../../rules/stride.disclosure-reachable-restricted-data.yaml"
        ))
        .unwrap();
        let hits = analyze_model(&near, std::slice::from_ref(&shipped)).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(
            hits[0]
                .recommendations
                .iter()
                .any(|text| text == "Apply control `isolate-restricted-data`"),
            "{hits:?}"
        );
    }

    #[test]
    fn restricted_data_carried_on_a_flow_is_reachable_disclosure() {
        let rule = parse_rule(include_str!(
            "../../rules/stride.disclosure-reachable-restricted-data.yaml"
        ))
        .unwrap();
        let carried = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: Carried
elements:
  - id: store
    type: data_store
    name: Orders DB
  - id: api
    type: api_endpoint
    name: Orders API
    properties: { internet_exposed: true }
flows:
  - id: f1
    source_id: store
    target_id: api
    protocol: sql
    data_ids: ["pii"]
data:
  - id: pii
    name: Customer PII
    sensitivity: restricted
"#,
        )
        .unwrap();
        let hits = analyze_model(&carried, std::slice::from_ref(&rule)).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        let nodes = hits[0].explanation["context"]["element"]["traversal"]["nodes"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            nodes.iter().any(|node| {
                node["id"] == "store"
                    && node["data"]
                        .as_array()
                        .is_some_and(|rows| rows.iter().any(|row| row["name"] == "Customer PII"))
            }),
            "{nodes:?}"
        );

        let public = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: Public
elements:
  - id: store
    type: data_store
    name: Orders DB
  - id: api
    type: api_endpoint
    name: Orders API
    properties: { internet_exposed: true }
flows:
  - id: f1
    source_id: store
    target_id: api
    protocol: sql
    data_ids: ["catalog"]
data:
  - id: catalog
    name: Product catalog
    sensitivity: public
"#,
        )
        .unwrap();
        let hits = analyze_model(&public, std::slice::from_ref(&rule)).unwrap();
        assert!(hits.is_empty(), "{hits:?}");
    }
}
