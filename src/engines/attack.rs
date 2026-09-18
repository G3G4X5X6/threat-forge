use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

use crate::domain::{
    AttackCoverage, AttackCoverageTactic, AttackCoverageTechnique, TaxonomyMapping,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlimAttackItem {
    pub kind: String,
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    pub short_name: Option<String>,
    pub parent_key: Option<String>,
    pub tactics: Vec<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlimAttackCatalog {
    pub spec_version: String,
    pub domain: String,
    pub items: Vec<SlimAttackItem>,
}

pub fn extract_enterprise_stix(stix_json: &str) -> Result<SlimAttackCatalog, String> {
    let root: Value = serde_json::from_str(stix_json).map_err(|err| err.to_string())?;
    let objects = root
        .get("objects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let spec_version = objects
        .iter()
        .find_map(|obj| {
            if obj.get("type").and_then(Value::as_str) == Some("x-mitre-collection") {
                obj.get("x_mitre_version")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".into());

    let mut stix_id_to_key = HashMap::new();
    for obj in &objects {
        if obj.get("type").and_then(Value::as_str) != Some("attack-pattern") {
            continue;
        }
        if let (Some(id), Some(key)) = (
            obj.get("id").and_then(Value::as_str),
            mitre_external_id(obj),
        ) {
            stix_id_to_key.insert(id.to_string(), key);
        }
    }

    let mut parent_of = HashMap::new();
    for obj in &objects {
        if obj.get("type").and_then(Value::as_str) != Some("relationship") {
            continue;
        }
        if obj.get("relationship_type").and_then(Value::as_str) != Some("subtechnique-of") {
            continue;
        }
        let Some(source) = obj.get("source_ref").and_then(Value::as_str) else {
            continue;
        };
        let Some(target) = obj.get("target_ref").and_then(Value::as_str) else {
            continue;
        };
        if let Some(parent_key) = stix_id_to_key.get(target) {
            parent_of.insert(source.to_string(), parent_key.clone());
        }
    }

    let mut items = Vec::new();
    for obj in &objects {
        match obj.get("type").and_then(Value::as_str).unwrap_or("") {
            "x-mitre-tactic" => {
                let short_name = obj
                    .get("x_mitre_shortname")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if !is_enterprise(obj) && short_name.is_none() {
                    continue;
                }
                let Some(key) = mitre_external_id(obj) else {
                    continue;
                };
                items.push(SlimAttackItem {
                    kind: "tactic".into(),
                    key,
                    name: obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    description: obj
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    short_name,
                    parent_key: None,
                    tactics: Vec::new(),
                    revoked: is_revoked(obj),
                });
            }
            "attack-pattern" => {
                if !is_enterprise(obj) {
                    continue;
                }
                let Some(key) = mitre_external_id(obj) else {
                    continue;
                };
                let is_sub = obj
                    .get("x_mitre_is_subtechnique")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let stix_id = obj.get("id").and_then(Value::as_str);
                let parent_key = stix_id.and_then(|id| parent_of.get(id).cloned());
                items.push(SlimAttackItem {
                    kind: if is_sub {
                        "subtechnique".into()
                    } else {
                        "technique".into()
                    },
                    key,
                    name: obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    description: obj
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    short_name: None,
                    parent_key,
                    tactics: tactics_from(obj),
                    revoked: is_revoked(obj),
                });
            }
            _ => {}
        }
    }

    if !items
        .iter()
        .any(|item| item.kind == "technique" || item.kind == "subtechnique")
    {
        return Err("no enterprise ATT&CK techniques".into());
    }
    items.sort_by(|left, right| left.kind.cmp(&right.kind).then(left.key.cmp(&right.key)));
    Ok(SlimAttackCatalog {
        spec_version,
        domain: "enterprise-attack".into(),
        items,
    })
}

pub fn embedded_slim_json() -> &'static str {
    include_str!("../../data/attack/enterprise-slim.json")
}

pub fn load_embedded_slim() -> SlimAttackCatalog {
    serde_json::from_str(embedded_slim_json()).expect("embedded ATT&CK slim catalog")
}

pub fn rollup_coverage(
    catalog: &SlimAttackCatalog,
    candidate_maps: &[(String, Vec<TaxonomyMapping>)],
    threat_maps: &[(String, Vec<TaxonomyMapping>)],
) -> Vec<AttackCoverageTactic> {
    let mut candidate_ids: HashMap<String, Vec<String>> = HashMap::new();
    let mut threat_ids: HashMap<String, Vec<String>> = HashMap::new();
    collect_attack_ids(&mut candidate_ids, candidate_maps);
    collect_attack_ids(&mut threat_ids, threat_maps);

    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for item in &catalog.items {
        if let Some(parent) = &item.parent_key {
            children
                .entry(parent.clone())
                .or_default()
                .push(item.key.clone());
        }
    }

    let mut tactics: Vec<AttackCoverageTactic> = catalog
        .items
        .iter()
        .filter(|item| item.kind == "tactic")
        .map(|tactic| {
            let short_name = tactic.short_name.clone().unwrap_or_default();
            let mut techniques: Vec<AttackCoverageTechnique> = catalog
                .items
                .iter()
                .filter(|item| item.kind == "technique" && technique_in_tactic(item, tactic))
                .map(|item| {
                    let subs: Vec<AttackCoverageTechnique> = catalog
                        .items
                        .iter()
                        .filter(|child| {
                            child.kind == "subtechnique"
                                && child.parent_key.as_deref() == Some(item.key.as_str())
                        })
                        .map(|child| coverage_technique(child, &[], &candidate_ids, &threat_ids))
                        .collect();
                    let mut technique = coverage_technique(
                        item,
                        children.get(&item.key).map(Vec::as_slice).unwrap_or(&[]),
                        &candidate_ids,
                        &threat_ids,
                    );
                    technique.subtechniques = subs;
                    technique
                })
                .collect();
            techniques.sort_by(|left, right| left.key.cmp(&right.key));
            AttackCoverageTactic {
                key: tactic.key.clone(),
                short_name,
                name: tactic.name.clone(),
                techniques,
            }
        })
        .collect();
    tactics.sort_by(|left, right| left.key.cmp(&right.key));
    tactics
}

pub fn navigator_layer(coverage: &AttackCoverage) -> Value {
    let mut techniques = Vec::new();
    for tactic in &coverage.tactics {
        for technique in &tactic.techniques {
            push_navigator_entry(&mut techniques, technique);
            for sub in &technique.subtechniques {
                push_navigator_entry(&mut techniques, sub);
            }
        }
    }
    json!({
        "name": "ATT&CK coverage",
        "versions": {
            "attack": attack_major(&coverage.spec_version),
            "navigator": "4.9",
            "layer": "4.5"
        },
        "domain": coverage.domain,
        "techniques": techniques
    })
}

fn collect_attack_ids(
    into: &mut HashMap<String, Vec<String>>,
    maps: &[(String, Vec<TaxonomyMapping>)],
) {
    for (id, mappings) in maps {
        for mapping in mappings {
            if mapping.scheme != "ATT&CK" {
                continue;
            }
            let ids = into.entry(mapping.key.clone()).or_default();
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
}

fn technique_in_tactic(item: &SlimAttackItem, tactic: &SlimAttackItem) -> bool {
    item.tactics
        .iter()
        .any(|name| Some(name.as_str()) == tactic.short_name.as_deref() || name == &tactic.key)
}

fn coverage_technique(
    item: &SlimAttackItem,
    children: &[String],
    candidate_ids: &HashMap<String, Vec<String>>,
    threat_ids: &HashMap<String, Vec<String>>,
) -> AttackCoverageTechnique {
    let mut keys = vec![item.key.clone()];
    keys.extend(children.iter().cloned());
    let mut cids = Vec::new();
    let mut tids = Vec::new();
    for key in keys {
        if let Some(ids) = candidate_ids.get(&key) {
            cids.extend(ids.iter().cloned());
        }
        if let Some(ids) = threat_ids.get(&key) {
            tids.extend(ids.iter().cloned());
        }
    }
    cids.sort();
    cids.dedup();
    tids.sort();
    tids.dedup();
    let status = if !tids.is_empty() {
        "threat"
    } else if !cids.is_empty() {
        "candidate"
    } else {
        "none"
    };
    AttackCoverageTechnique {
        key: item.key.clone(),
        name: item.name.clone(),
        revoked: item.revoked,
        status: status.into(),
        candidate_ids: cids,
        threat_ids: tids,
        subtechniques: Vec::new(),
    }
}

fn push_navigator_entry(out: &mut Vec<Value>, technique: &AttackCoverageTechnique) {
    if technique.status == "none" {
        return;
    }
    let (score, noun, count) = if technique.status == "threat" {
        (2, "threat", technique.threat_ids.len())
    } else {
        (1, "candidate", technique.candidate_ids.len())
    };
    let suffix = if count == 1 { "" } else { "s" };
    out.push(json!({
        "techniqueID": technique.key,
        "score": score,
        "comment": format!("{count} {noun}{suffix}")
    }));
}

fn attack_major(spec_version: &str) -> String {
    spec_version
        .split('.')
        .next()
        .unwrap_or(spec_version)
        .to_string()
}

fn is_enterprise(obj: &Value) -> bool {
    obj.get("x_mitre_domains")
        .and_then(Value::as_array)
        .is_some_and(|domains| {
            domains
                .iter()
                .any(|domain| domain.as_str() == Some("enterprise-attack"))
        })
}

fn mitre_external_id(obj: &Value) -> Option<String> {
    obj.get("external_references")?
        .as_array()?
        .iter()
        .find_map(|reference| {
            if reference.get("source_name").and_then(Value::as_str) == Some("mitre-attack") {
                reference
                    .get("external_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                None
            }
        })
}

fn tactics_from(obj: &Value) -> Vec<String> {
    obj.get("kill_chain_phases")
        .and_then(Value::as_array)
        .map(|phases| {
            phases
                .iter()
                .filter_map(|phase| {
                    let chain = phase
                        .get("kill_chain_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if chain.contains("mitre") {
                        phase
                            .get("phase_name")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn is_revoked(obj: &Value) -> bool {
    obj.get("revoked").and_then(Value::as_bool).unwrap_or(false)
        || obj
            .get("x_mitre_deprecated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_keeps_enterprise_subs_and_revoked_drops_ics() {
        let raw = include_str!("../../tests/fixtures/attack-stix-min.json");
        let catalog = extract_enterprise_stix(raw).unwrap();
        assert_eq!(catalog.spec_version, "16.1");
        assert_eq!(catalog.domain, "enterprise-attack");
        let keys: Vec<_> = catalog.items.iter().map(|i| i.key.as_str()).collect();
        assert!(keys.contains(&"TA0001"));
        assert!(keys.contains(&"T1190"));
        assert!(keys.contains(&"T1078.004"));
        assert!(keys.contains(&"T9999"));
        assert!(!keys.contains(&"T0800"));
        let sub = catalog.items.iter().find(|i| i.key == "T1078.004").unwrap();
        assert_eq!(sub.kind, "subtechnique");
        assert_eq!(sub.parent_key.as_deref(), Some("T1078"));
        assert!(
            catalog
                .items
                .iter()
                .find(|i| i.key == "T9999")
                .unwrap()
                .revoked
        );
    }

    #[test]
    fn extract_rejects_empty_enterprise() {
        let raw = r#"{"type":"bundle","objects":[]}"#;
        assert!(extract_enterprise_stix(raw).is_err());
    }

    fn sample_catalog() -> SlimAttackCatalog {
        SlimAttackCatalog {
            spec_version: "16.1".into(),
            domain: "enterprise-attack".into(),
            items: vec![
                SlimAttackItem {
                    kind: "tactic".into(),
                    key: "TA0001".into(),
                    name: "Initial Access".into(),
                    description: None,
                    short_name: Some("initial-access".into()),
                    parent_key: None,
                    tactics: vec![],
                    revoked: false,
                },
                SlimAttackItem {
                    kind: "technique".into(),
                    key: "T1190".into(),
                    name: "Exploit Public-Facing Application".into(),
                    description: None,
                    short_name: None,
                    parent_key: None,
                    tactics: vec!["initial-access".into()],
                    revoked: false,
                },
                SlimAttackItem {
                    kind: "technique".into(),
                    key: "T1078".into(),
                    name: "Valid Accounts".into(),
                    description: None,
                    short_name: None,
                    parent_key: None,
                    tactics: vec!["initial-access".into()],
                    revoked: false,
                },
                SlimAttackItem {
                    kind: "subtechnique".into(),
                    key: "T1078.004".into(),
                    name: "Cloud Accounts".into(),
                    description: None,
                    short_name: None,
                    parent_key: Some("T1078".into()),
                    tactics: vec!["initial-access".into()],
                    revoked: false,
                },
                SlimAttackItem {
                    kind: "technique".into(),
                    key: "T9999".into(),
                    name: "Revoked Tech".into(),
                    description: None,
                    short_name: None,
                    parent_key: None,
                    tactics: vec!["initial-access".into()],
                    revoked: true,
                },
            ],
        }
    }

    #[test]
    fn rollup_promotes_parent_from_subtechnique_and_prefers_threat() {
        use crate::domain::TaxonomyMapping;
        let catalog = sample_catalog();
        let candidate_maps = vec![(
            "cand-sub".into(),
            vec![TaxonomyMapping {
                scheme: "ATT&CK".into(),
                key: "T1078.004".into(),
            }],
        )];
        let threat_maps = vec![(
            "threat-pub".into(),
            vec![TaxonomyMapping {
                scheme: "ATT&CK".into(),
                key: "T1190".into(),
            }],
        )];
        let tactics = rollup_coverage(&catalog, &candidate_maps, &threat_maps);
        let techniques = &tactics[0].techniques;
        let t1190 = techniques.iter().find(|row| row.key == "T1190").unwrap();
        assert_eq!(t1190.status, "threat");
        assert_eq!(t1190.threat_ids, vec!["threat-pub"]);
        let t1078 = techniques.iter().find(|row| row.key == "T1078").unwrap();
        assert_eq!(t1078.status, "candidate");
        assert_eq!(t1078.candidate_ids, vec!["cand-sub"]);
        let sub = t1078
            .subtechniques
            .iter()
            .find(|row| row.key == "T1078.004")
            .unwrap();
        assert_eq!(sub.status, "candidate");
        let revoked = techniques.iter().find(|row| row.key == "T9999").unwrap();
        assert_eq!(revoked.status, "none");
        assert!(revoked.revoked);
    }

    #[test]
    fn navigator_skips_none_and_scores_threats() {
        let coverage = AttackCoverage {
            spec_version: "16.1".into(),
            domain: "enterprise-attack".into(),
            tactics: vec![AttackCoverageTactic {
                key: "TA0001".into(),
                short_name: "initial-access".into(),
                name: "Initial Access".into(),
                techniques: vec![
                    AttackCoverageTechnique {
                        key: "T1190".into(),
                        name: "Exploit Public-Facing Application".into(),
                        revoked: false,
                        status: "threat".into(),
                        candidate_ids: vec![],
                        threat_ids: vec!["t1".into()],
                        subtechniques: vec![],
                    },
                    AttackCoverageTechnique {
                        key: "T9999".into(),
                        name: "Revoked Tech".into(),
                        revoked: true,
                        status: "none".into(),
                        candidate_ids: vec![],
                        threat_ids: vec![],
                        subtechniques: vec![],
                    },
                ],
            }],
        };
        let layer = navigator_layer(&coverage);
        assert_eq!(layer["versions"]["attack"], "16");
        assert_eq!(layer["versions"]["layer"], "4.5");
        let techniques = layer["techniques"].as_array().unwrap();
        assert_eq!(techniques.len(), 1);
        assert_eq!(techniques[0]["techniqueID"], "T1190");
        assert_eq!(techniques[0]["score"], 2);
    }

    #[test]
    #[ignore]
    fn generate_slim_catalog() {
        let raw = std::fs::read_to_string("/tmp/enterprise-attack.json").expect("stix bundle");
        let catalog = extract_enterprise_stix(&raw).expect("extract");
        std::fs::create_dir_all("data/attack").unwrap();
        std::fs::write(
            "data/attack/enterprise-slim.json",
            serde_json::to_string(&catalog).unwrap(),
        )
        .unwrap();
        eprintln!(
            "wrote {} items spec {}",
            catalog.items.len(),
            catalog.spec_version
        );
    }
}
