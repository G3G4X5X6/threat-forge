use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
    pub properties: Value,
}

impl CanonicalModel {
    pub fn from_yaml(text: &str) -> Result<Self, serde_yaml::Error> {
        serde_yaml::from_str(text)
    }

    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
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
            environment,
            tags,
            elements: architecture
                .elements
                .iter()
                .map(CanonicalElement::from_element)
                .collect(),
            flows: architecture
                .flows
                .iter()
                .map(CanonicalFlow::from_flow)
                .collect(),
            boundaries: architecture
                .boundaries
                .iter()
                .map(CanonicalBoundary::from_boundary)
                .collect(),
            assets: vec![],
            data: vec![],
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
            "csrf_protection": self.properties.get("csrf_protection").cloned().unwrap_or(Value::Bool(true)),
            "mass_assignment": self.properties.get("mass_assignment").cloned().unwrap_or(Value::Bool(false)),
            "authentication": self.properties.get("authentication").cloned().unwrap_or(json!({})),
            "encryption": self.properties.get("encryption").cloned().unwrap_or(json!({})),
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

impl CanonicalBoundary {
    fn from_boundary(b: &TrustBoundary) -> Self {
        Self {
            id: b.id.clone(),
            name: b.name.clone(),
            parent_id: b.parent_id.clone(),
            properties: serde_json::from_str(&b.properties_json).unwrap_or(json!({})),
        }
    }
}
