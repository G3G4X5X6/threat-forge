use serde_json::{json, Value};

use crate::canonical::{
    CanonicalBoundary, CanonicalElement, CanonicalFlow, CanonicalModel, CanonicalPoint,
    CanonicalSize,
};

/// Detect OpenAPI / Dockerfile / Kubernetes and build a canonical architecture draft.
/// Returns Ok(None) when the text is not one of those formats so callers can fall through.
pub fn try_parse_code_assist(text: &str) -> Result<Option<(CanonicalModel, &'static str)>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if looks_like_openapi(trimmed) {
        return Ok(Some((from_openapi(trimmed)?, "openapi")));
    }
    if looks_like_dockerfile(trimmed) {
        return Ok(Some((from_dockerfile(trimmed)?, "dockerfile")));
    }
    if looks_like_kubernetes(trimmed) {
        return Ok(Some((from_kubernetes(trimmed)?, "kubernetes")));
    }
    Ok(None)
}

fn looks_like_openapi(text: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        return v.get("openapi").is_some() || v.get("swagger").is_some();
    }
    if let Ok(v) = serde_yaml::from_str::<Value>(text) {
        return v.get("openapi").is_some() || v.get("swagger").is_some();
    }
    false
}

fn looks_like_dockerfile(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_start();
        t.to_ascii_uppercase().starts_with("FROM ")
    }) && text.lines().any(|line| {
        let u = line.trim_start().to_ascii_uppercase();
        u.starts_with("EXPOSE ")
            || u.starts_with("CMD ")
            || u.starts_with("ENTRYPOINT ")
            || u.starts_with("COPY ")
            || u.starts_with("ADD ")
            || u.starts_with("RUN ")
    })
}

fn looks_like_kubernetes(text: &str) -> bool {
    let docs = split_yaml_docs(text);
    docs.iter().any(|doc| {
        serde_yaml::from_str::<Value>(doc)
            .ok()
            .map(|v| {
                v.get("apiVersion").is_some()
                    && v.get("kind")
                        .and_then(Value::as_str)
                        .map(|k| {
                            matches!(
                                k,
                                "Deployment"
                                    | "Service"
                                    | "StatefulSet"
                                    | "DaemonSet"
                                    | "Ingress"
                                    | "Pod"
                            )
                        })
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    })
}

fn split_yaml_docs(text: &str) -> Vec<&str> {
    text.split("\n---")
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect()
}

fn from_openapi(text: &str) -> Result<CanonicalModel, String> {
    let root: Value = if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(|e| format!("openapi json: {e}"))?
    } else {
        serde_yaml::from_str(text).map_err(|e| format!("openapi yaml: {e}"))?
    };
    let title = root
        .pointer("/info/title")
        .and_then(Value::as_str)
        .unwrap_or("OpenAPI Service")
        .to_string();
    let version = root
        .get("openapi")
        .or_else(|| root.get("swagger"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let mut elements = vec![
        CanonicalElement {
            id: "internet".into(),
            type_name: "external_entity".into(),
            subtype: None,
            name: "API Client".into(),
            description: Some("Caller inferred from OpenAPI document".into()),
            position: Some(CanonicalPoint { x: 48.0, y: 140.0 }),
            size: None,
            tags: vec!["openapi".into()],
            properties: json!({ "trust_zone": "internet" }),
            boundary_ids: vec![],
        },
        CanonicalElement {
            id: "api".into(),
            type_name: "process".into(),
            subtype: Some("service".into()),
            name: title.clone(),
            description: Some(format!("Generated from OpenAPI {version}")),
            position: Some(CanonicalPoint { x: 300.0, y: 140.0 }),
            size: None,
            tags: vec!["openapi".into()],
            properties: json!({
                "internet_exposed": true,
                "openapi_version": version,
                "authentication": { "required": openapi_has_security(&root) }
            }),
            boundary_ids: vec!["edge".into()],
        },
    ];

    let mut flows = vec![CanonicalFlow {
        id: "flow-client-api".into(),
        source_id: "internet".into(),
        target_id: "api".into(),
        name: Some("HTTPS".into()),
        protocol: Some("HTTPS".into()),
        authentication: json!({ "required": openapi_has_security(&root) }),
        encryption: json!({ "enabled": true }),
        data_ids: vec![],
        properties: json!({ "source": "openapi" }),
    }];

    // Group path prefixes into backing stores when x-threat-forge-datastore or obvious db ops appear.
    if openapi_touches_persistence(&root) {
        elements.push(CanonicalElement {
            id: "data".into(),
            type_name: "data_store".into(),
            subtype: None,
            name: "Backing Store".into(),
            description: Some("Inferred because paths suggest persistence".into()),
            position: Some(CanonicalPoint { x: 560.0, y: 140.0 }),
            size: None,
            tags: vec!["openapi".into()],
            properties: json!({ "stores_sensitive_data": true }),
            boundary_ids: vec!["edge".into()],
        });
        flows.push(CanonicalFlow {
            id: "flow-api-data".into(),
            source_id: "api".into(),
            target_id: "data".into(),
            name: Some("Persistence".into()),
            protocol: Some("SQL".into()),
            authentication: json!({ "required": true }),
            encryption: json!({ "enabled": true }),
            data_ids: vec![],
            properties: json!({ "source": "openapi" }),
        });
    }

    let path_count = root
        .get("paths")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0);

    Ok(CanonicalModel {
        schema_version: "1.0".into(),
        id: "tm-openapi-draft".into(),
        name: title,
        description: Some(format!(
            "Architecture draft from OpenAPI ({path_count} paths). Review before commit."
        )),
        project_id: None,
        project_name: None,
        environment: None,
        tags: vec!["code-assist".into(), "openapi".into()],
        elements,
        flows,
        boundaries: vec![CanonicalBoundary {
            id: "edge".into(),
            name: "Service Boundary".into(),
            parent_id: None,
            position: Some(CanonicalPoint { x: 240.0, y: 48.0 }),
            size: Some(CanonicalSize {
                width: 480.0,
                height: 280.0,
            }),
            member_ids: vec!["api".into()],
            properties: json!({}),
        }],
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
    })
}

fn openapi_has_security(root: &Value) -> bool {
    root.get("security")
        .map(|s| !s.is_null() && s.as_array().map(|a| !a.is_empty()).unwrap_or(true))
        .unwrap_or(false)
        || root
            .pointer("/components/securitySchemes")
            .and_then(Value::as_object)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
}

fn openapi_touches_persistence(root: &Value) -> bool {
    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        return false;
    };
    for (path, item) in paths {
        let p = path.to_ascii_lowercase();
        if p.contains("db") || p.contains("storage") || p.contains("repo") {
            return true;
        }
        if let Some(obj) = item.as_object() {
            for method in ["post", "put", "patch", "delete"] {
                if obj.contains_key(method) {
                    return true;
                }
            }
        }
    }
    false
}

fn from_dockerfile(text: &str) -> Result<CanonicalModel, String> {
    let mut from_image = "unknown".to_string();
    let mut exposes: Vec<u16> = Vec::new();
    let mut user = None;
    let mut has_healthcheck = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("FROM ") {
            from_image = trimmed[5..]
                .split_whitespace()
                .next()
                .unwrap_or("unknown")
                .into();
        } else if upper.starts_with("EXPOSE ") {
            for part in trimmed[7..].split_whitespace() {
                let port = part.split('/').next().unwrap_or(part);
                if let Ok(n) = port.parse::<u16>() {
                    exposes.push(n);
                }
            }
        } else if upper.starts_with("USER ") {
            user = Some(trimmed[5..].trim().to_string());
        } else if upper.starts_with("HEALTHCHECK ") {
            has_healthcheck = true;
        }
    }
    if exposes.is_empty() && from_image == "unknown" {
        return Err("dockerfile missing FROM/EXPOSE".into());
    }
    let internet = !exposes.is_empty();
    let root_user = user
        .as_deref()
        .map(|u| u == "root" || u == "0")
        .unwrap_or(true);

    Ok(CanonicalModel {
        schema_version: "1.0".into(),
        id: "tm-dockerfile-draft".into(),
        name: format!("Container ({from_image})"),
        description: Some("Architecture draft from Dockerfile. Review before commit.".into()),
        project_id: None,
        project_name: None,
        environment: None,
        tags: vec!["code-assist".into(), "dockerfile".into()],
        elements: vec![
            CanonicalElement {
                id: "internet".into(),
                type_name: "external_entity".into(),
                subtype: None,
                name: "Network Client".into(),
                description: None,
                position: Some(CanonicalPoint { x: 48.0, y: 140.0 }),
                size: None,
                tags: vec![],
                properties: json!({ "trust_zone": "internet" }),
                boundary_ids: vec![],
            },
            CanonicalElement {
                id: "app".into(),
                type_name: "process".into(),
                subtype: Some("container".into()),
                name: "Container App".into(),
                description: Some(format!("Image base: {from_image}")),
                position: Some(CanonicalPoint { x: 300.0, y: 140.0 }),
                size: None,
                tags: vec!["dockerfile".into()],
                properties: json!({
                    "internet_exposed": internet,
                    "image": from_image,
                    "exposed_ports": exposes,
                    "runs_as_root": root_user,
                    "healthcheck": has_healthcheck,
                    "authentication": { "required": false }
                }),
                boundary_ids: vec!["container".into()],
            },
        ],
        flows: if internet {
            vec![CanonicalFlow {
                id: "flow-net-app".into(),
                source_id: "internet".into(),
                target_id: "app".into(),
                name: Some("Exposed ports".into()),
                protocol: Some("TCP".into()),
                authentication: json!({ "required": false }),
                encryption: json!({ "enabled": false }),
                data_ids: vec![],
                properties: json!({ "ports": exposes }),
            }]
        } else {
            vec![]
        },
        boundaries: vec![CanonicalBoundary {
            id: "container".into(),
            name: "Container".into(),
            parent_id: None,
            position: Some(CanonicalPoint { x: 240.0, y: 60.0 }),
            size: Some(CanonicalSize {
                width: 280.0,
                height: 220.0,
            }),
            member_ids: vec!["app".into()],
            properties: json!({}),
        }],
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
    })
}

fn from_kubernetes(text: &str) -> Result<CanonicalModel, String> {
    let mut deployments: Vec<(String, bool, Vec<u16>)> = Vec::new();
    let mut services: Vec<(String, Vec<u16>, bool)> = Vec::new();
    for doc in split_yaml_docs(text) {
        let Ok(v) = serde_yaml::from_str::<Value>(doc) else {
            continue;
        };
        let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
        let name = v
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("workload")
            .to_string();
        match kind {
            "Deployment" | "StatefulSet" | "DaemonSet" | "Pod" => {
                let root = containers_run_as_root(&v);
                let ports = container_ports(&v);
                deployments.push((name, root, ports));
            }
            "Service" => {
                let ports = service_ports(&v);
                let external = v
                    .pointer("/spec/type")
                    .and_then(Value::as_str)
                    .map(|t| matches!(t, "LoadBalancer" | "NodePort"))
                    .unwrap_or(false);
                services.push((name, ports, external));
            }
            "Ingress" => {
                services.push((format!("{name}-ingress"), vec![80, 443], true));
            }
            _ => {}
        }
    }
    if deployments.is_empty() && services.is_empty() {
        return Err("kubernetes document had no Deployment/Service/Ingress".into());
    }

    let mut elements = Vec::new();
    let mut flows = Vec::new();
    let mut members = Vec::new();
    let internet_needed = services.iter().any(|(_, _, ext)| *ext)
        || deployments.iter().any(|(_, _, p)| !p.is_empty());
    if internet_needed {
        elements.push(CanonicalElement {
            id: "internet".into(),
            type_name: "external_entity".into(),
            subtype: None,
            name: "Cluster Ingress".into(),
            description: None,
            position: Some(CanonicalPoint { x: 40.0, y: 140.0 }),
            size: None,
            tags: vec![],
            properties: json!({ "trust_zone": "internet" }),
            boundary_ids: vec![],
        });
    }

    let mut x = 260.0;
    for (idx, (name, root, ports)) in deployments.iter().enumerate() {
        let id = format!("workload-{idx}");
        members.push(id.clone());
        elements.push(CanonicalElement {
            id: id.clone(),
            type_name: "process".into(),
            subtype: Some("kubernetes".into()),
            name: name.clone(),
            description: Some("Generated from Kubernetes manifest".into()),
            position: Some(CanonicalPoint { x, y: 140.0 }),
            size: None,
            tags: vec!["kubernetes".into()],
            properties: json!({
                "internet_exposed": !ports.is_empty() || services.iter().any(|(_,_,e)| *e),
                "runs_as_root": root,
                "ports": ports,
                "authentication": { "required": false }
            }),
            boundary_ids: vec!["ns".into()],
        });
        if internet_needed {
            flows.push(CanonicalFlow {
                id: format!("flow-net-{idx}"),
                source_id: "internet".into(),
                target_id: id,
                name: Some("Service traffic".into()),
                protocol: Some("HTTPS".into()),
                authentication: json!({ "required": false }),
                encryption: json!({ "enabled": true }),
                data_ids: vec![],
                properties: json!({ "source": "kubernetes" }),
            });
        }
        x += 200.0;
    }

    // If only services were present, still model a process.
    if deployments.is_empty() {
        elements.push(CanonicalElement {
            id: "workload-0".into(),
            type_name: "process".into(),
            subtype: Some("kubernetes".into()),
            name: services
                .first()
                .map(|(n, _, _)| n.clone())
                .unwrap_or_else(|| "Service".into()),
            description: Some("Inferred workload behind Service/Ingress".into()),
            position: Some(CanonicalPoint { x: 300.0, y: 140.0 }),
            size: None,
            tags: vec!["kubernetes".into()],
            properties: json!({
                "internet_exposed": true,
                "authentication": { "required": false }
            }),
            boundary_ids: vec!["ns".into()],
        });
        members.push("workload-0".into());
        if internet_needed {
            flows.push(CanonicalFlow {
                id: "flow-net-0".into(),
                source_id: "internet".into(),
                target_id: "workload-0".into(),
                name: Some("Service traffic".into()),
                protocol: Some("HTTPS".into()),
                authentication: json!({ "required": false }),
                encryption: json!({ "enabled": true }),
                data_ids: vec![],
                properties: json!({ "source": "kubernetes" }),
            });
        }
    }

    Ok(CanonicalModel {
        schema_version: "1.0".into(),
        id: "tm-k8s-draft".into(),
        name: "Kubernetes Workload".into(),
        description: Some(
            "Architecture draft from Kubernetes manifests. Review before commit.".into(),
        ),
        project_id: None,
        project_name: None,
        environment: None,
        tags: vec!["code-assist".into(), "kubernetes".into()],
        elements,
        flows,
        boundaries: vec![CanonicalBoundary {
            id: "ns".into(),
            name: "Namespace".into(),
            parent_id: None,
            position: Some(CanonicalPoint { x: 200.0, y: 40.0 }),
            size: Some(CanonicalSize {
                width: 520.0,
                height: 280.0,
            }),
            member_ids: members,
            properties: json!({}),
        }],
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
    })
}

fn containers_run_as_root(doc: &Value) -> bool {
    let path = doc
        .pointer("/spec/template/spec")
        .or_else(|| doc.pointer("/spec"));
    let Some(spec) = path else {
        return true;
    };
    if let Some(false) = spec
        .pointer("/securityContext/runAsNonRoot")
        .and_then(Value::as_bool)
    {
        return true;
    }
    if let Some(0) = spec
        .pointer("/securityContext/runAsUser")
        .and_then(Value::as_i64)
    {
        return true;
    }
    if let Some(user) = spec
        .pointer("/securityContext/runAsUser")
        .and_then(Value::as_i64)
    {
        return user == 0;
    }
    // Default optimistic root unless runAsNonRoot true
    !spec
        .pointer("/securityContext/runAsNonRoot")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn container_ports(doc: &Value) -> Vec<u16> {
    let mut ports = Vec::new();
    let containers = doc
        .pointer("/spec/template/spec/containers")
        .or_else(|| doc.pointer("/spec/containers"))
        .and_then(Value::as_array);
    if let Some(list) = containers {
        for c in list {
            if let Some(ps) = c.get("ports").and_then(Value::as_array) {
                for p in ps {
                    if let Some(n) = p.get("containerPort").and_then(Value::as_u64) {
                        ports.push(n as u16);
                    }
                }
            }
        }
    }
    ports
}

fn service_ports(doc: &Value) -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(ps) = doc.pointer("/spec/ports").and_then(Value::as_array) {
        for p in ps {
            if let Some(n) = p.get("port").and_then(Value::as_u64) {
                ports.push(n as u16);
            }
        }
    }
    ports
}

/// Preview helper for the agent: format + element/flow counts without persisting.
pub fn preview_code_assist(text: &str) -> Result<Value, String> {
    match try_parse_code_assist(text)? {
        Some((model, format)) => Ok(json!({
            "format": format,
            "name": model.name,
            "elements": model.elements.len(),
            "flows": model.flows.len(),
            "boundaries": model.boundaries.len(),
            "element_ids": model.elements.iter().map(|e| &e.id).collect::<Vec<_>>(),
        })),
        None => Ok(json!({
            "format": Value::Null,
            "message": "not an OpenAPI, Dockerfile, or Kubernetes document"
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_builds_api_and_store() {
        let doc = r#"{
          "openapi": "3.0.3",
          "info": {"title": "Payments API", "version": "1.0.0"},
          "paths": {
            "/charges": {
              "post": {"responses": {"200": {"description": "ok"}}}
            }
          },
          "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}
        }"#;
        let (model, format) = try_parse_code_assist(doc).unwrap().unwrap();
        assert_eq!(format, "openapi");
        assert!(model.elements.iter().any(|e| e.id == "api"));
        assert!(model.elements.iter().any(|e| e.id == "data"));
        assert!(model.flows.iter().any(|f| f.source_id == "internet"));
    }

    #[test]
    fn dockerfile_marks_exposed_root_container() {
        let df = "FROM alpine:3.19\nEXPOSE 8080\nCMD [\"./app\"]\n";
        let (model, format) = try_parse_code_assist(df).unwrap().unwrap();
        assert_eq!(format, "dockerfile");
        let app = model.elements.iter().find(|e| e.id == "app").unwrap();
        assert_eq!(app.properties["internet_exposed"], json!(true));
        assert_eq!(app.properties["runs_as_root"], json!(true));
    }

    #[test]
    fn kubernetes_deployment_and_service() {
        let yaml = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: LoadBalancer
  ports:
    - port: 80
"#;
        let (model, format) = try_parse_code_assist(yaml).unwrap().unwrap();
        assert_eq!(format, "kubernetes");
        assert!(model.elements.iter().any(|e| e.type_name == "process"));
        assert!(model.flows.iter().any(|f| f.source_id == "internet"));
    }

    #[test]
    fn canonical_yaml_is_not_code_assist() {
        let yaml = include_str!("../../examples/example-threat-model.yaml");
        assert!(try_parse_code_assist(yaml).unwrap().is_none());
    }
}
