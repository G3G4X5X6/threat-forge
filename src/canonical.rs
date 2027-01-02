use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use utoipa::ToSchema;

use crate::domain::{Architecture, ArchitectureElement, DataFlow, TrustBoundary};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalModel {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub elements: Vec<CanonicalElement>,
    #[serde(default)]
    pub flows: Vec<CanonicalFlow>,
    #[serde(default)]
    pub boundaries: Vec<CanonicalBoundary>,
    #[serde(default)]
    pub assets: Vec<Value>,
    #[serde(default)]
    pub data: Vec<Value>,
    #[serde(default)]
    pub threats: Vec<DomainObjectSummary>,
    #[serde(default)]
    pub risks: Vec<DomainObjectSummary>,
    #[serde(default)]
    pub candidates: Vec<DomainObjectSummary>,
    #[serde(default)]
    pub controls: Vec<DomainObjectSummary>,
    #[serde(default)]
    pub findings: Vec<DomainObjectSummary>,
    #[serde(default)]
    pub remediations: Vec<DomainObjectSummary>,
    /// Full security records for export and revision restore. Omitted on a file export
    /// when every collection is empty. Revision snapshots always include the block,
    /// including empty collections, so restore can roll the workspace back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityExport>,
    /// Analyze triggers. Present on export and revision snapshots, including the
    /// default of all triggers off, so restore can roll the policy back. Older files
    /// omit it and leave the stored policy alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_policy: Option<crate::domain::AnalysisPolicy>,
    /// Modeling kit. Present on export and revision snapshots, including a null name
    /// when the model has no kit, so restore can roll the kit back. Older files omit
    /// it and leave the stored profile alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ExportedProfile>,
    /// Architecture freeze. Present on export and revision snapshots, including false,
    /// so restore can roll the lock back. Older files omit it and leave the stored
    /// lock alone. File import does not change the lock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_locked: Option<bool>,
    /// Lifecycle (`draft`, `in_review`, `approved`, `published`, `archived`). Present
    /// on export and revision snapshots so restore can roll it back, including a jump
    /// the transition graph would reject. Restoring into `approved` or `published` from a
    /// different status requires `model.approve`, and restoring a `published` snapshot
    /// enforces validation and the release gate before writing. Older files omit it. File
    /// import does not change it, and restore does not fire the publish analysis trigger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Release gate policy. Present on export and revision snapshots: the stored policy
    /// object when the model has one of its own, or null when the platform defaults are in
    /// force, so restore can roll the bar back in either direction. Older files omit it and
    /// leave the stored policy alone.
    #[serde(
        default,
        deserialize_with = "deserialize_present_gate_policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub gate_policy: Option<Option<crate::engines::gate::GatePolicy>>,
    /// The organization's active risk model definition, the score ladder the stored release
    /// gate reads risk bands from. Present on export and revision snapshots so a file gate and
    /// a report rendered from the file read scores against the same ladder as the stored model.
    /// It describes how the source organization reads scores; import and snapshot restore do
    /// not write it back, because the risk model belongs to the organization, not the model.
    /// Older files omit it and are read against the built-in DREAD ladder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_model: Option<crate::engines::risk::RiskModelDef>,
    /// The label of the organization's active risk model, `name@version`, the label analysis
    /// runs record as `risk_model_version`. The definition above carries a method and bands but
    /// no name, so the label travels beside it and a technical report rendered from the file can
    /// name the risk model the same way the stored technical report does. Like `risk_model`, it
    /// describes the source organization; import and snapshot restore do not write it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_model_version: Option<String>,
    /// The model's latest analysis run id and rule pack label, the same values the stored
    /// technical and executive reports name. Present on export and revision snapshots when the
    /// model has been analyzed at least once. Import, draft commit, and snapshot restore do not
    /// write analysis runs back. Older files omit it and file reports print n/a.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<ExportedAnalysis>,
}

/// Latest analysis run metadata carried on export and revision snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ExportedAnalysis {
    pub id: String,
    pub rule_pack_version: String,
}

/// Tells a missing gate_policy (outer None: leave the stored policy alone) apart from an
/// explicit null gate_policy (inner None: the platform defaults).
fn deserialize_present_gate_policy<'de, D>(
    deserializer: D,
) -> Result<Option<Option<crate::engines::gate::GatePolicy>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<crate::engines::gate::GatePolicy>::deserialize(deserializer).map(Some)
}

/// Compact domain-object fingerprint stored inside revision snapshots for Compare.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct DomainObjectSummary {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

fn default_open() -> String {
    "open".into()
}

fn default_medium() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedProfile {
    #[serde(default)]
    pub name: Option<String>,
}

fn default_not_implemented() -> String {
    "not_implemented".into()
}

/// Threats, scenarios, risks, controls, and the review records that travel with a model.
/// Newer collections are optional so an older `security` block does not erase them.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityExport {
    #[serde(default)]
    pub threats: Vec<ExportedThreat>,
    #[serde(default)]
    pub scenarios: Vec<ExportedScenario>,
    #[serde(default)]
    pub risks: Vec<ExportedRisk>,
    #[serde(default)]
    pub controls: Vec<ExportedControl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<ExportedFinding>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediations: Option<Vec<ExportedRemediation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<ExportedEvidence>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<ExportedReference>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<ExportedCandidate>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_exceptions: Option<Vec<ExportedRuleException>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treatments: Option<Vec<ExportedTreatment>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifications: Option<Vec<ExportedVerification>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<Vec<ExportedComment>>,
    /// The `Threat -> Requirement -> Control` statements. Optional so a snapshot written before
    /// the collection existed does not erase requirements added later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Vec<ExportedRequirement>>,
}

impl SecurityExport {
    pub fn is_empty(&self) -> bool {
        self.threats.is_empty()
            && self.scenarios.is_empty()
            && self.risks.is_empty()
            && self.controls.is_empty()
            && self.findings.as_ref().is_none_or(Vec::is_empty)
            && self.remediations.as_ref().is_none_or(Vec::is_empty)
            && self.evidence.as_ref().is_none_or(Vec::is_empty)
            && self.references.as_ref().is_none_or(Vec::is_empty)
            && self.candidates.as_ref().is_none_or(Vec::is_empty)
            && self.rule_exceptions.as_ref().is_none_or(Vec::is_empty)
            && self.treatments.as_ref().is_none_or(Vec::is_empty)
            && self.verifications.as_ref().is_none_or(Vec::is_empty)
            && self.comments.as_ref().is_none_or(Vec::is_empty)
            && self.requirements.as_ref().is_none_or(Vec::is_empty)
    }
}

/// A security requirement as it travels in an export or a revision snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRequirement {
    pub id: String,
    pub code: String,
    pub title: String,
    pub statement: String,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default = "default_requirement_status")]
    pub status: String,
    #[serde(default = "default_requirement_priority")]
    pub priority: String,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub control_implementation_id: Option<String>,
    #[serde(default)]
    pub element_ids: Vec<String>,
    #[serde(default)]
    pub verification_method: Option<String>,
    #[serde(default)]
    pub verification_procedure: Option<String>,
}

fn default_requirement_status() -> String {
    "draft".into()
}

fn default_requirement_priority() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedThreat {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default = "default_medium")]
    pub severity: String,
    #[serde(default)]
    pub stride: Option<String>,
    #[serde(default)]
    pub library_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub generated_by: Option<String>,
    #[serde(default)]
    pub affected_element_ids: Vec<String>,
    #[serde(default)]
    pub taxonomy: Vec<crate::domain::TaxonomyMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedScenario {
    pub id: String,
    pub threat_id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRisk {
    pub id: String,
    pub title: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub scenario_id: Option<String>,
    /// Which method scored this risk: `dread`, `cvss_31`, or `matrix`. A file written before the
    /// platform carried a method is read as DREAD, which is what it was scored with.
    #[serde(default = "default_dread")]
    pub scoring_method: String,
    /// The breakdown the score was calculated from, tagged with its method. Required on import:
    /// without it there is no way to know which inputs produced a stored score, and inventing one
    /// would invent evidence for a security conclusion.
    #[serde(default)]
    pub calculated_breakdown: Option<crate::engines::risk::RiskBreakdown>,
    #[serde(default)]
    pub calculated_score: i64,
    #[serde(default)]
    pub final_score: i64,
    #[serde(default)]
    pub override_breakdown: Option<crate::engines::risk::RiskBreakdown>,
    #[serde(default)]
    pub override_score: Option<i64>,
    #[serde(default)]
    pub override_reason: Option<String>,
    /// The score the risk was first recorded with, once it has been re-scored. Absent means the
    /// calculated values are still the first ones, which is what a file written before re-scoring
    /// existed carries — so a round trip through a file preserves the history the platform keeps.
    #[serde(default)]
    pub original_scoring_method: Option<String>,
    #[serde(default)]
    pub original_breakdown: Option<crate::engines::risk::RiskBreakdown>,
    #[serde(default)]
    pub original_score: Option<i64>,
    /// Who re-scored it and when. Carried so a reader of the file can tell a reviewed figure from a
    /// first pass without the database.
    #[serde(default)]
    pub rescored_by: Option<String>,
    #[serde(default)]
    pub rescored_at: Option<String>,
}

fn default_dread() -> String {
    "dread".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedControl {
    pub id: String,
    pub control_id: String,
    #[serde(default = "default_not_implemented")]
    pub status: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub threat_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedFinding {
    pub id: String,
    pub title: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default = "default_medium")]
    pub severity: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub risk_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRemediation {
    pub id: String,
    pub finding_id: String,
    pub title: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub due_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedEvidence {
    pub id: String,
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub related_type: Option<String>,
    #[serde(default)]
    pub related_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedReference {
    pub id: String,
    pub related_type: String,
    pub related_id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedCandidate {
    pub id: String,
    pub rule_id: String,
    pub rule_version: String,
    #[serde(default)]
    pub rule_pack_version: Option<String>,
    #[serde(default)]
    pub library_id: Option<String>,
    pub fingerprint: String,
    pub title: String,
    #[serde(default = "default_candidate")]
    pub status: String,
    #[serde(default = "default_medium")]
    pub severity: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default = "default_rule_engine")]
    pub generated_by: String,
    #[serde(default)]
    pub affected_element_ids: Vec<String>,
    #[serde(default)]
    pub evidence: Value,
    #[serde(default)]
    pub recommendations: Value,
    #[serde(default)]
    pub explanation: Value,
    #[serde(default)]
    pub taxonomy: Vec<crate::domain::TaxonomyMapping>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub suppression_reason: Option<String>,
    #[serde(default)]
    pub suppression_expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedRuleException {
    pub id: String,
    pub rule_id: String,
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

fn default_candidate() -> String {
    "candidate".into()
}

fn default_rule_engine() -> String {
    "rule_engine".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedTreatment {
    pub id: String,
    pub risk_id: String,
    pub strategy: String,
    #[serde(default = "default_planned")]
    pub status: String,
    #[serde(default)]
    pub notes: Option<String>,
    /// Review date of an acceptance. Absent means the acceptance never expires; older files
    /// omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedVerification {
    pub id: String,
    pub implementation_id: String,
    pub result: String,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_planned() -> String {
    "planned".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedComment {
    pub id: String,
    pub author_id: String,
    pub body: String,
    #[serde(default)]
    pub related_type: Option<String>,
    #[serde(default)]
    pub related_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalElement {
    pub id: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default)]
    pub subtype: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub position: Option<CanonicalPoint>,
    #[serde(default)]
    pub size: Option<CanonicalSize>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub properties: Value,
    #[serde(default)]
    pub boundary_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CanonicalPoint {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CanonicalSize {
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalFlow {
    pub id: String,
    pub source_id: String,
    pub target_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub authentication: Value,
    #[serde(default)]
    pub encryption: Value,
    #[serde(default)]
    pub data_ids: Vec<String>,
    #[serde(default)]
    pub properties: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalBoundary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub position: Option<CanonicalPoint>,
    #[serde(default)]
    pub size: Option<CanonicalSize>,
    #[serde(default)]
    pub member_ids: Vec<String>,
    #[serde(default)]
    pub properties: Value,
}

impl CanonicalModel {
    pub fn from_yaml(text: &str) -> Result<Self, serde_yaml::Error> {
        let mut model: Self = serde_yaml::from_str(text)?;
        model.hydrate_memberships();
        Ok(model)
    }

    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        let mut model: Self = serde_json::from_str(text)?;
        model.hydrate_memberships();
        Ok(model)
    }

    fn hydrate_memberships(&mut self) {
        let mut by_element: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for element in &self.elements {
            if !element.boundary_ids.is_empty() {
                by_element
                    .entry(element.id.clone())
                    .or_default()
                    .extend(element.boundary_ids.iter().cloned());
            }
        }
        for boundary in &self.boundaries {
            for member_id in &boundary.member_ids {
                by_element
                    .entry(member_id.clone())
                    .or_default()
                    .push(boundary.id.clone());
            }
        }
        for element in &mut self.elements {
            if let Some(ids) = by_element.get(&element.id) {
                let mut ids = ids.clone();
                ids.sort();
                ids.dedup();
                element.boundary_ids = ids;
            }
        }
        let mut members_by_boundary: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for element in &self.elements {
            for boundary_id in &element.boundary_ids {
                members_by_boundary
                    .entry(boundary_id.clone())
                    .or_default()
                    .push(element.id.clone());
            }
        }
        for boundary in &mut self.boundaries {
            if let Some(ids) = members_by_boundary.get(&boundary.id) {
                let mut ids = ids.clone();
                ids.extend(boundary.member_ids.iter().cloned());
                ids.sort();
                ids.dedup();
                boundary.member_ids = ids;
            }
        }
    }

    pub fn to_yaml(&self) -> Result<String, serde_yaml::Error> {
        serde_yaml::to_string(self)
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_architecture(
        model_id: &str,
        name: &str,
        description: Option<String>,
        environment: Option<String>,
        tags: Vec<String>,
        architecture: &Architecture,
    ) -> Self {
        Self {
            schema_version: "1.0".into(),
            id: model_id.to_string(),
            name: name.to_string(),
            description,
            project_id: None,
            project_name: None,
            environment,
            tags,
            elements: architecture
                .elements
                .iter()
                .map(|el| {
                    let mut element = CanonicalElement::from_element(el);
                    element.boundary_ids = architecture
                        .memberships
                        .iter()
                        .filter(|m| m.element_id == el.id)
                        .map(|m| m.boundary_id.clone())
                        .collect();
                    element
                })
                .collect(),
            flows: architecture
                .flows
                .iter()
                .map(|flow| {
                    let mut canonical = CanonicalFlow::from_flow(flow);
                    let crosses = flow.crosses_trust_boundary.as_bool()
                        || flow_crosses_memberships(
                            &flow.source_id,
                            &flow.target_id,
                            &architecture.memberships,
                        );
                    merge_crosses(&mut canonical.properties, crosses);
                    canonical
                })
                .collect(),
            boundaries: architecture
                .boundaries
                .iter()
                .map(|b| {
                    let mut boundary = CanonicalBoundary::from_boundary(b);
                    boundary.member_ids = architecture
                        .memberships
                        .iter()
                        .filter(|m| m.boundary_id == b.id)
                        .map(|m| m.element_id.clone())
                        .collect();
                    boundary
                })
                .collect(),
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
        }
    }
}

impl CanonicalElement {
    fn from_element(el: &ArchitectureElement) -> Self {
        let properties: Value =
            serde_json::from_str(&el.properties_json).unwrap_or_else(|_| json!({}));
        let tags: Vec<String> = serde_json::from_str(&el.tags_json).unwrap_or_default();
        Self {
            id: el.id.clone(),
            type_name: el.r#type.clone(),
            subtype: el.subtype.clone(),
            name: el.name.clone(),
            description: el.description.clone(),
            position: Some(CanonicalPoint {
                x: el.position_x,
                y: el.position_y,
            }),
            size: Some(CanonicalSize {
                width: el.width,
                height: el.height,
            }),
            tags,
            properties,
            boundary_ids: Vec::new(),
        }
    }

    pub fn as_context(&self) -> Value {
        json!({
            "id": self.id,
            "type": self.type_name,
            "subtype": self.subtype,
            "name": self.name,
            "description": self.description,
            "tags": self.tags,
            "internet_exposed": self.properties.get("internet_exposed").cloned().unwrap_or(Value::Bool(false)),
            "public": self.properties.get("public").cloned().unwrap_or(Value::Bool(false)),
            "privileged": self.properties.get("privileged").cloned().unwrap_or(Value::Bool(false)),
            "host_network": self.properties.get("host_network").cloned().unwrap_or(Value::Bool(false)),
            "in_trust_boundary": Value::Bool(!self.boundary_ids.is_empty()),
            "csrf_protection": self.properties.get("csrf_protection").cloned().unwrap_or(Value::Bool(true)),
            "secure_cookies": self.properties.get("secure_cookies").cloned().unwrap_or(Value::Bool(true)),
            "mtls": self.properties.get("mtls").cloned().unwrap_or(Value::Bool(true)),
            "mass_assignment": self.properties.get("mass_assignment").cloned().unwrap_or(Value::Bool(false)),
            "audit_logging": self.properties.get("audit_logging").cloned().unwrap_or(Value::Bool(false)),
            "rate_limiting": self.properties.get("rate_limiting").cloned().unwrap_or(Value::Bool(false)),
            // Controls that a well-built interface is expected to have default to `true`, so the
            // matching rule fires only when the modeler records the control as missing. Risk
            // indicators default to `false` for the same reason: never infer a finding.
            "request_size_limit": self.properties.get("request_size_limit").cloned().unwrap_or(Value::Bool(true)),
            "response_filtering": self.properties.get("response_filtering").cloned().unwrap_or(Value::Bool(true)),
            "url_allowlist": self.properties.get("url_allowlist").cloned().unwrap_or(Value::Bool(true)),
            "response_validation": self.properties.get("response_validation").cloned().unwrap_or(Value::Bool(true)),
            "readonly_rootfs": self.properties.get("readonly_rootfs").cloned().unwrap_or(Value::Bool(true)),
            "fetches_user_url": self.properties.get("fetches_user_url").cloned().unwrap_or(Value::Bool(false)),
            "third_party_api": self.properties.get("third_party_api").cloned().unwrap_or(Value::Bool(false)),
            "debug_errors": self.properties.get("debug_errors").cloned().unwrap_or(Value::Bool(false)),
            "cors_wildcard": self.properties.get("cors_wildcard").cloned().unwrap_or(Value::Bool(false)),
            // Expected controls default true; risk indicators default false (never infer a finding).
            "mfa": self.properties.get("mfa").cloned().unwrap_or(Value::Bool(true)),
            "admin_interface": self.properties.get("admin_interface").cloned().unwrap_or(Value::Bool(false)),
            "input_validation": self.properties.get("input_validation").cloned().unwrap_or(Value::Bool(true)),
            "unrestricted_egress": self.properties.get("unrestricted_egress").cloned().unwrap_or(Value::Bool(false)),
            "run_as_root": self.properties.get("run_as_root").cloned().unwrap_or(Value::Bool(false)),
            "deprecated": self.properties.get("deprecated").cloned().unwrap_or(Value::Bool(false)),
            "network_policy": self.properties.get("network_policy").cloned().unwrap_or(Value::Bool(true)),
            "image_pinned": self.properties.get("image_pinned").cloned().unwrap_or(Value::Bool(true)),
            "authentication": self.properties.get("authentication").cloned().unwrap_or(json!({})),
            "authorization": self.properties.get("authorization").cloned().unwrap_or(json!({"required": true})),
            "encryption": self.properties.get("encryption").cloned().unwrap_or(json!({})),
            // Tenancy is a risk indicator like `internet_exposed`, so an unrecorded value means
            // single-tenant rather than "assume the worst".
            "tenancy": self.properties.get("tenancy").cloned().unwrap_or(json!({"multi_tenant": false})),
            "properties": self.properties,
        })
    }
}

impl CanonicalFlow {
    fn from_flow(flow: &DataFlow) -> Self {
        Self {
            id: flow.id.clone(),
            source_id: flow.source_id.clone(),
            target_id: flow.target_id.clone(),
            name: flow.name.clone(),
            protocol: flow.protocol.clone(),
            authentication: serde_json::from_str(&flow.authentication_json).unwrap_or(json!({})),
            encryption: serde_json::from_str(&flow.encryption_json).unwrap_or(json!({})),
            data_ids: serde_json::from_str(&flow.data_ids_json).unwrap_or_default(),
            properties: serde_json::from_str(&flow.properties_json).unwrap_or(json!({})),
        }
    }

    pub fn as_context(&self) -> Value {
        let classification = property_text(&self.properties, "classification");
        let confidentiality = property_text(&self.properties, "confidentiality");
        let integrity = property_text(&self.properties, "integrity");
        let availability = property_text(&self.properties, "availability");
        let classified =
            is_sensitive_label(&classification) || is_sensitive_label(&confidentiality);
        json!({
            "id": self.id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "name": self.name,
            "protocol": self.protocol,
            "authentication": self.authentication,
            "encryption": self.encryption,
            "data_ids": self.data_ids,
            "properties": self.properties,
            "classification": classification,
            "confidentiality": confidentiality,
            "integrity": integrity,
            "availability": availability,
            "classified": classified,
        })
    }

    pub fn encryption_enabled(&self) -> bool {
        self.encryption
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn authentication_required(&self) -> bool {
        self.authentication
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

fn property_text(properties: &Value, key: &str) -> String {
    properties
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn is_sensitive_label(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "confidential" | "restricted" | "secret" | "high"
    )
}

impl CanonicalBoundary {
    fn from_boundary(b: &TrustBoundary) -> Self {
        Self {
            id: b.id.clone(),
            name: b.name.clone(),
            parent_id: b.parent_id.clone(),
            position: Some(CanonicalPoint {
                x: b.position_x,
                y: b.position_y,
            }),
            size: Some(CanonicalSize {
                width: b.width,
                height: b.height,
            }),
            member_ids: Vec::new(),
            properties: serde_json::from_str(&b.properties_json).unwrap_or(json!({})),
        }
    }
}

pub fn flow_crosses_memberships(
    source_id: &str,
    target_id: &str,
    memberships: &[crate::domain::BoundaryMembership],
) -> bool {
    let source: std::collections::BTreeSet<&str> = memberships
        .iter()
        .filter(|m| m.element_id == source_id)
        .map(|m| m.boundary_id.as_str())
        .collect();
    let target: std::collections::BTreeSet<&str> = memberships
        .iter()
        .filter(|m| m.element_id == target_id)
        .map(|m| m.boundary_id.as_str())
        .collect();
    source != target
}

fn merge_crosses(properties: &mut Value, crosses: bool) {
    match properties {
        Value::Object(map) => {
            map.insert("crosses_trust_boundary".into(), json!(crosses));
        }
        _ => *properties = json!({ "crosses_trust_boundary": crosses }),
    }
}

pub fn point_in_rect(px: f64, py: f64, x: f64, y: f64, width: f64, height: f64) -> bool {
    px >= x && px <= x + width && py >= y && py <= y + height
}

/// Structured compare between two CanonicalModel snapshots (architecture + domain summaries).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ArchitectureDiff {
    pub elements: EntityDiff,
    pub flows: EntityDiff,
    pub boundaries: EntityDiff,
    #[serde(default)]
    pub threats: EntityDiff,
    #[serde(default)]
    pub risks: EntityDiff,
    #[serde(default)]
    pub candidates: EntityDiff,
    #[serde(default)]
    pub controls: EntityDiff,
    #[serde(default)]
    pub findings: EntityDiff,
    #[serde(default)]
    pub remediations: EntityDiff,
    #[serde(default)]
    pub assets: EntityDiff,
    #[serde(default)]
    pub data: EntityDiff,
    #[serde(default)]
    pub comments: EntityDiff,
    #[serde(default)]
    pub references: EntityDiff,
    #[serde(default)]
    pub rule_exceptions: EntityDiff,
    #[serde(default)]
    pub treatments: EntityDiff,
    #[serde(default)]
    pub verifications: EntityDiff,
    #[serde(default)]
    pub evidence: EntityDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema, Default)]
pub struct EntityDiff {
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
    pub changed: Vec<ChangedEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct DiffEntry {
    pub id: String,
    pub label: String,
    /// Parent record to open when this row is a treatment or verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ChangedEntry {
    pub id: String,
    pub label: String,
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_id: Option<String>,
}

impl CanonicalModel {
    /// Compare architecture + domain summaries.
    /// Layout-only changes (position/size) are ignored so rename and structural edits stay visible.
    pub fn diff_architecture(&self, other: &CanonicalModel) -> ArchitectureDiff {
        ArchitectureDiff {
            elements: diff_entities(
                self.elements
                    .iter()
                    .map(|e| (e.id.clone(), e.name.clone(), element_fields(e))),
                other
                    .elements
                    .iter()
                    .map(|e| (e.id.clone(), e.name.clone(), element_fields(e))),
            ),
            flows: diff_entities(
                self.flows
                    .iter()
                    .map(|f| (f.id.clone(), flow_label(f), flow_fields(f))),
                other
                    .flows
                    .iter()
                    .map(|f| (f.id.clone(), flow_label(f), flow_fields(f))),
            ),
            boundaries: diff_entities(
                self.boundaries
                    .iter()
                    .map(|b| (b.id.clone(), b.name.clone(), boundary_fields(b))),
                other
                    .boundaries
                    .iter()
                    .map(|b| (b.id.clone(), b.name.clone(), boundary_fields(b))),
            ),
            threats: diff_domain_summaries(&self.threats, &other.threats),
            risks: diff_domain_summaries(&self.risks, &other.risks),
            candidates: diff_domain_summaries(&self.candidates, &other.candidates),
            controls: diff_domain_summaries(&self.controls, &other.controls),
            findings: diff_domain_summaries(&self.findings, &other.findings),
            remediations: diff_domain_summaries(&self.remediations, &other.remediations),
            assets: diff_inventory(&self.assets, &other.assets),
            data: diff_inventory(&self.data, &other.data),
            comments: diff_comments(self, other),
            references: diff_references(self, other),
            rule_exceptions: diff_rule_exceptions(self, other),
            treatments: diff_treatments(self, other),
            verifications: diff_verifications(self, other),
            evidence: diff_evidence(self, other),
        }
    }
}

fn domain_fields(item: &DomainObjectSummary) -> Vec<(String, String)> {
    let mut fields = vec![
        ("title".into(), item.title.clone()),
        ("status".into(), item.status.clone()),
        ("severity".into(), item.severity.clone()),
    ];
    if let Some(rule_id) = &item.rule_id {
        fields.push(("rule_id".into(), rule_id.clone()));
    }
    fields
}

fn diff_domain_summaries(from: &[DomainObjectSummary], to: &[DomainObjectSummary]) -> EntityDiff {
    diff_entities(
        from.iter()
            .map(|item| (item.id.clone(), item.title.clone(), domain_fields(item))),
        to.iter()
            .map(|item| (item.id.clone(), item.title.clone(), domain_fields(item))),
    )
}

fn diff_inventory(from: &[Value], to: &[Value]) -> EntityDiff {
    diff_entities(
        from.iter()
            .filter_map(inventory_entry)
            .map(ComparedRecord::into_entry),
        to.iter()
            .filter_map(inventory_entry)
            .map(ComparedRecord::into_entry),
    )
}

struct ComparedRecord {
    id: String,
    label: String,
    fields: Vec<(String, String)>,
}

impl ComparedRecord {
    fn into_entry(self) -> (String, String, Vec<(String, String)>) {
        (self.id, self.label, self.fields)
    }
}

fn comment_rows(model: &CanonicalModel) -> &[ExportedComment] {
    model
        .security
        .as_ref()
        .and_then(|security| security.comments.as_deref())
        .unwrap_or(&[])
}

fn diff_comments(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        comment_rows(from)
            .iter()
            .map(comment_entry)
            .map(ComparedRecord::into_entry),
        comment_rows(to)
            .iter()
            .map(comment_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn reference_rows(model: &CanonicalModel) -> &[ExportedReference] {
    model
        .security
        .as_ref()
        .and_then(|security| security.references.as_deref())
        .unwrap_or(&[])
}

fn diff_references(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        reference_rows(from)
            .iter()
            .map(reference_entry)
            .map(ComparedRecord::into_entry),
        reference_rows(to)
            .iter()
            .map(reference_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn exception_rows(model: &CanonicalModel) -> &[ExportedRuleException] {
    model
        .security
        .as_ref()
        .and_then(|security| security.rule_exceptions.as_deref())
        .unwrap_or(&[])
}

fn diff_rule_exceptions(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        exception_rows(from)
            .iter()
            .map(exception_entry)
            .map(ComparedRecord::into_entry),
        exception_rows(to)
            .iter()
            .map(exception_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn text_field(name: &str, value: Option<&str>) -> (String, String) {
    (name.to_string(), value.unwrap_or("").trim().to_string())
}

fn comment_entry(row: &ExportedComment) -> ComparedRecord {
    let label = if row.body.trim().is_empty() {
        row.id.clone()
    } else {
        row.body.clone()
    };
    ComparedRecord {
        id: row.id.clone(),
        label,
        fields: vec![
            text_field("body", Some(&row.body)),
            text_field("related_type", row.related_type.as_deref()),
            text_field("related_id", row.related_id.as_deref()),
        ],
    }
}

fn reference_entry(row: &ExportedReference) -> ComparedRecord {
    let label = if row.title.trim().is_empty() {
        row.id.clone()
    } else {
        row.title.clone()
    };
    ComparedRecord {
        id: row.id.clone(),
        label,
        fields: vec![
            text_field("title", Some(&row.title)),
            text_field("url", Some(&row.url)),
            text_field("related_type", Some(&row.related_type)),
            text_field("related_id", Some(&row.related_id)),
        ],
    }
}

fn exception_entry(row: &ExportedRuleException) -> ComparedRecord {
    let label = if row.rule_id.trim().is_empty() {
        row.id.clone()
    } else {
        row.rule_id.clone()
    };
    ComparedRecord {
        id: row.id.clone(),
        label,
        fields: vec![
            text_field("rule_id", Some(&row.rule_id)),
            text_field("reason", Some(&row.reason)),
            text_field("expires_at", row.expires_at.as_deref()),
        ],
    }
}

impl CanonicalModel {
    /// The acceptance review date in force for a risk in this file: the one on the latest
    /// treatment recorded for it. Exported treatments are in recording order, so the last row
    /// for the risk is the latest decision, and a later treatment without a date clears an
    /// earlier expiry. `None` means the acceptance never expires.
    pub fn latest_accept_expires_at(&self, risk_id: &str) -> Option<String> {
        treatment_rows(self)
            .iter()
            .rev()
            .find(|row| row.risk_id == risk_id)
            .and_then(|row| row.accept_expires_at.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }
}

fn treatment_rows(model: &CanonicalModel) -> &[ExportedTreatment] {
    model
        .security
        .as_ref()
        .and_then(|security| security.treatments.as_deref())
        .unwrap_or(&[])
}

fn diff_treatments(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        treatment_rows(from)
            .iter()
            .map(treatment_entry)
            .map(ComparedRecord::into_entry),
        treatment_rows(to)
            .iter()
            .map(treatment_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn verification_rows(model: &CanonicalModel) -> &[ExportedVerification] {
    model
        .security
        .as_ref()
        .and_then(|security| security.verifications.as_deref())
        .unwrap_or(&[])
}

fn evidence_rows(model: &CanonicalModel) -> &[ExportedEvidence] {
    model
        .security
        .as_ref()
        .and_then(|security| security.evidence.as_deref())
        .unwrap_or(&[])
}

fn diff_evidence(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        evidence_rows(from)
            .iter()
            .map(evidence_entry)
            .map(ComparedRecord::into_entry),
        evidence_rows(to)
            .iter()
            .map(evidence_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn evidence_entry(row: &ExportedEvidence) -> ComparedRecord {
    let label = if row.title.trim().is_empty() {
        row.id.clone()
    } else {
        row.title.clone()
    };
    ComparedRecord {
        id: row.id.clone(),
        label,
        fields: vec![
            text_field("kind", Some(&row.kind)),
            text_field("title", Some(&row.title)),
            text_field("body", row.body.as_deref()),
            text_field("url", row.url.as_deref()),
            text_field("related_type", row.related_type.as_deref()),
            text_field("related_id", row.related_id.as_deref()),
        ],
    }
}

fn diff_verifications(from: &CanonicalModel, to: &CanonicalModel) -> EntityDiff {
    diff_entities(
        verification_rows(from)
            .iter()
            .map(verification_entry)
            .map(ComparedRecord::into_entry),
        verification_rows(to)
            .iter()
            .map(verification_entry)
            .map(ComparedRecord::into_entry),
    )
}

fn noted_label(id: &str, notes: Option<&str>, fallback: &str) -> String {
    notes
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let fallback = fallback.trim();
            if fallback.is_empty() {
                None
            } else {
                Some(fallback.to_string())
            }
        })
        .unwrap_or_else(|| id.to_string())
}

fn treatment_entry(row: &ExportedTreatment) -> ComparedRecord {
    ComparedRecord {
        id: row.id.clone(),
        label: noted_label(&row.id, row.notes.as_deref(), &row.strategy),
        fields: vec![
            text_field("strategy", Some(&row.strategy)),
            text_field("status", Some(&row.status)),
            text_field("notes", row.notes.as_deref()),
            text_field("risk_id", Some(&row.risk_id)),
            text_field("accept_expires_at", row.accept_expires_at.as_deref()),
        ],
    }
}

fn verification_entry(row: &ExportedVerification) -> ComparedRecord {
    ComparedRecord {
        id: row.id.clone(),
        label: noted_label(&row.id, row.notes.as_deref(), &row.result),
        fields: vec![
            text_field("result", Some(&row.result)),
            text_field("notes", row.notes.as_deref()),
            text_field("implementation_id", Some(&row.implementation_id)),
        ],
    }
}

fn inventory_entry(row: &Value) -> Option<ComparedRecord> {
    let id = row
        .get("id")
        .and_then(|value| value.as_str())
        .filter(|id| !id.is_empty())?;
    let name = row
        .get("name")
        .and_then(|value| value.as_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(id)
        .to_string();
    let text = |key: &str| {
        row.get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    };
    let element_ids = row
        .get("element_ids")
        .and_then(|value| value.as_array())
        .map(|ids| {
            let mut values: Vec<String> = ids
                .iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect();
            values.sort();
            values.join(",")
        })
        .unwrap_or_default();
    Some(ComparedRecord {
        id: id.to_string(),
        label: name.clone(),
        fields: vec![
            ("name".into(), name),
            ("description".into(), text("description")),
            ("classification".into(), text("classification")),
            ("sensitivity".into(), text("sensitivity")),
            ("asset_class".into(), text("asset_class")),
            ("confidentiality".into(), text("confidentiality")),
            ("integrity".into(), text("integrity")),
            ("availability".into(), text("availability")),
            ("element_ids".into(), element_ids),
        ],
    })
}

fn flow_label(f: &CanonicalFlow) -> String {
    f.name
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| format!("{}→{}", f.source_id, f.target_id))
}

fn element_fields(e: &CanonicalElement) -> Vec<(String, String)> {
    vec![
        ("name".into(), e.name.clone()),
        ("type".into(), e.type_name.clone()),
        ("subtype".into(), e.subtype.clone().unwrap_or_default()),
        (
            "description".into(),
            e.description.clone().unwrap_or_default(),
        ),
        ("tags".into(), sorted_join(&e.tags)),
        ("properties".into(), stable_json(&e.properties)),
        ("boundary_ids".into(), sorted_join(&e.boundary_ids)),
    ]
}

fn flow_fields(f: &CanonicalFlow) -> Vec<(String, String)> {
    vec![
        ("source_id".into(), f.source_id.clone()),
        ("target_id".into(), f.target_id.clone()),
        ("name".into(), f.name.clone().unwrap_or_default()),
        ("protocol".into(), f.protocol.clone().unwrap_or_default()),
        ("authentication".into(), stable_json(&f.authentication)),
        ("encryption".into(), stable_json(&f.encryption)),
        ("data_ids".into(), sorted_join(&f.data_ids)),
        ("properties".into(), stable_json(&f.properties)),
    ]
}

fn boundary_fields(b: &CanonicalBoundary) -> Vec<(String, String)> {
    vec![
        ("name".into(), b.name.clone()),
        ("parent_id".into(), b.parent_id.clone().unwrap_or_default()),
        ("member_ids".into(), sorted_join(&b.member_ids)),
        ("properties".into(), stable_json(&b.properties)),
    ]
}

fn parent_open_id(fields: &[(String, String)]) -> Option<String> {
    for key in ["risk_id", "implementation_id"] {
        if let Some((_, value)) = fields.iter().find(|(name, _)| name == key) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn diff_entities<I, J>(from: I, to: J) -> EntityDiff
where
    I: IntoIterator<Item = (String, String, Vec<(String, String)>)>,
    J: IntoIterator<Item = (String, String, Vec<(String, String)>)>,
{
    use std::collections::BTreeMap;
    let from_map: BTreeMap<String, (String, Vec<(String, String)>)> = from
        .into_iter()
        .map(|(id, label, fields)| (id, (label, fields)))
        .collect();
    let to_map: BTreeMap<String, (String, Vec<(String, String)>)> = to
        .into_iter()
        .map(|(id, label, fields)| (id, (label, fields)))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (id, (label, fields)) in &to_map {
        if !from_map.contains_key(id) {
            added.push(DiffEntry {
                id: id.clone(),
                label: label.clone(),
                open_id: parent_open_id(fields),
            });
        }
    }
    for (id, (label, fields)) in &from_map {
        if !to_map.contains_key(id) {
            removed.push(DiffEntry {
                id: id.clone(),
                label: label.clone(),
                open_id: parent_open_id(fields),
            });
        }
    }
    for (id, (to_label, to_fields)) in &to_map {
        if let Some((from_label, from_fields)) = from_map.get(id) {
            let mut fields = Vec::new();
            let from_lookup: BTreeMap<&str, &str> = from_fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            for (k, v) in to_fields {
                if from_lookup.get(k.as_str()).copied() != Some(v.as_str()) {
                    fields.push(k.clone());
                }
            }
            for (k, _) in from_fields {
                if !to_fields.iter().any(|(tk, _)| tk == k) {
                    fields.push(k.clone());
                }
            }
            fields.sort();
            fields.dedup();
            if !fields.is_empty() {
                changed.push(ChangedEntry {
                    id: id.clone(),
                    label: if to_label.is_empty() {
                        from_label.clone()
                    } else {
                        to_label.clone()
                    },
                    fields,
                    open_id: parent_open_id(to_fields),
                });
            }
        }
    }

    EntityDiff {
        added,
        removed,
        changed,
    }
}

fn sorted_join(items: &[String]) -> String {
    let mut sorted = items.to_vec();
    sorted.sort();
    sorted.join(",")
}

fn stable_json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_model() -> CanonicalModel {
        CanonicalModel {
            schema_version: "1.0".into(),
            id: "m1".into(),
            name: "Model".into(),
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
        }
    }

    #[test]
    fn detects_element_rename_and_add() {
        let mut from = empty_model();
        from.elements.push(CanonicalElement {
            id: "api".into(),
            type_name: "process".into(),
            subtype: None,
            name: "API".into(),
            description: None,
            position: None,
            size: None,
            tags: vec![],
            properties: json!({}),
            boundary_ids: vec![],
        });
        let mut to = from.clone();
        to.elements[0].name = "Gateway".into();
        to.elements.push(CanonicalElement {
            id: "db".into(),
            type_name: "data_store".into(),
            subtype: None,
            name: "DB".into(),
            description: None,
            position: None,
            size: None,
            tags: vec![],
            properties: json!({}),
            boundary_ids: vec![],
        });
        let diff = from.diff_architecture(&to);
        assert_eq!(diff.elements.added.len(), 1);
        assert_eq!(diff.elements.added[0].id, "db");
        assert_eq!(diff.elements.changed.len(), 1);
        assert_eq!(diff.elements.changed[0].id, "api");
        assert!(diff.elements.changed[0].fields.contains(&"name".into()));
        assert!(diff.elements.removed.is_empty());
    }

    #[test]
    fn from_yaml_copies_boundary_member_ids_onto_elements() {
        let model = CanonicalModel::from_yaml(
            r#"
schema_version: "1.0"
id: tm
name: zoned
elements:
  - id: store
    type: data_store
    name: Bucket
flows: []
boundaries:
  - id: vpc
    name: VPC
    member_ids: [store]
"#,
        )
        .unwrap();
        assert_eq!(model.elements[0].boundary_ids, vec!["vpc"]);
        let ctx = model.elements[0].as_context();
        assert_eq!(ctx["in_trust_boundary"], json!(true));
        assert_eq!(ctx["host_network"], json!(false));
        assert_eq!(ctx["authorization"]["required"], json!(true));
        assert_eq!(ctx["secure_cookies"], json!(true));
        assert_eq!(ctx["mtls"], json!(true));
    }

    #[test]
    fn as_context_exposes_host_network_and_empty_zone() {
        let element = CanonicalElement {
            id: "worker".into(),
            type_name: "microservice".into(),
            subtype: None,
            name: "Worker".into(),
            description: None,
            position: None,
            size: None,
            tags: vec![],
            properties: json!({"host_network": true}),
            boundary_ids: vec![],
        };
        let ctx = element.as_context();
        assert_eq!(ctx["host_network"], json!(true));
        assert_eq!(ctx["in_trust_boundary"], json!(false));
    }
}
